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

use crate::CronSchedule;
#[cfg(feature = "cron-tz")]
use crate::{CronTimeZone, DstPolicy};

type FiberKey = (u64, u64);

#[inline]
fn fiber_key_of(fiber: &cordis_core::Fiber, ctx: &Context) -> FiberKey {
  (fiber.id(), if fiber.is_root() { 0 } else { ctx.generation() })
}

#[inline]
fn is_fiber_live(fiber: &cordis_core::Fiber, ctx: &Context) -> bool {
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}

#[inline]
fn is_context_live(ctx: &Context) -> bool {
  is_fiber_live(ctx.fiber(), ctx)
}

#[inline]
fn load_ts(atom: &AtomicI64) -> Option<i64> {
  let ts = atom.load(Ordering::Acquire);
  (ts != NONE_TS).then_some(ts)
}

#[inline]
fn store_duration_ms(atom: &AtomicI64, duration: Duration) {
  atom.store(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX), Ordering::Release);
}

const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
const WALL_CLOCK_MAX_SLEEP_CHUNK: Duration = Duration::from_secs(60);
const CLOCK_RESYNC_THROTTLE_MS: u64 = 1_000;
const CLOCK_DRIFT_DEADBAND_MS: i64 = 50;
const MIN_INTERVAL: Duration = Duration::from_millis(1);
const FLAG_CANCELLED: u8 = 1;
const FLAG_FINISHED: u8 = 2;
const FLAG_PAUSED: u8 = 4;
const FLAG_RUNNING: u8 = 8;
const FLAG_COUNTED: u8 = 16;
const FLAG_EVICTED: u8 = 32;
const NONE_TS: i64 = i64::MIN;
const NUM_SHARDS: usize = 8;
const SHARD_BITS: u32 = 3;
const SHARD_MASK: u64 = (NUM_SHARDS as u64) - 1;
const SLOT_BITS: u32 = 21;
const SLOT_MASK: u64 = (1u64 << SLOT_BITS) - 1;
const SEQ_SHIFT: u32 = SLOT_BITS + SHARD_BITS;
const NONE_SLOT: u32 = u32::MAX;
const WAKE_AWAKE: u64 = 0;
const WAKE_IMMEDIATE: u64 = 1;
const WAKE_NS_OFFSET: u64 = 2;
const WAKE_NONE: u64 = u64::MAX;
const PENDING_EVICT_WAKE_THRESHOLD: usize = 256;

static NEXT_THREAD_SHARD: AtomicUsize = AtomicUsize::new(0);
static SCHEDULERS: LazyLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = LazyLock::new(|| Mutex::new(FastMap::default()));

thread_local! {
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Weak<Scheduler>)>> = const { RefCell::new(None) };
  static THREAD_SHARD: usize = NEXT_THREAD_SHARD.fetch_add(1, Ordering::Relaxed) & (NUM_SHARDS - 1);
}

#[inline]
fn current_shard_idx() -> usize {
  THREAD_SHARD.try_with(|&idx| idx).unwrap_or(0)
}

#[inline]
fn name_shard_idx(name: &str) -> usize {
  let mut h: u64 = 0xcbf2_9ce4_8422_2325;
  for &b in name.as_bytes() {
    h ^= u64::from(b);
    h = h.wrapping_mul(0x0100_0000_01b3);
  }
  ((h ^ (h >> 32)) as usize) & (NUM_SHARDS - 1)
}

#[inline]
const fn shard_idx_of(job_id: u64) -> usize {
  ((job_id >> SLOT_BITS) & SHARD_MASK) as usize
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

macro_rules! job_option_setters {
  ($( $(#[$meta:meta])* $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $(
      $(#[$meta])*
      pub fn $fn_name(mut self, value: $ty) -> Self {
        self.$field = Some(value);
        self
      }
    )*
  };
  (into $( $(#[$meta:meta])* $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $(
      $(#[$meta])*
      pub fn $fn_name(mut self, value: impl Into<$ty>) -> Self {
        self.$field = Some(value.into());
        self
      }
    )*
  };
}

macro_rules! handle_opt_getters {
  ($( $(#[$meta:meta])* $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $(
      $(#[$meta])*
      pub fn $fn_name(&self) -> Option<$ty> {
        self.opts().and_then(|o| o.$field)
      }
    )*
  };
}

/// Configuration options for scheduling a timer job with [`TimerService::schedule_in`] or [`TimerService::try_schedule_in`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JobOptions {
  /// Optional unique name for O(1) lookup, cancellation, and rescheduling.
  pub name: Option<String>,
  /// Optional logical group key for O(k) bulk listing, pause, resume, and cancellation.
  pub group: Option<String>,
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
  #[cfg(feature = "cron-tz")]
  pub timezone: Option<CronTimeZone>,
  /// Optional DST transition policy override applied to [`TimerSchedule::Cron`] jobs.
  #[cfg(feature = "cron-tz")]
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
  job_option_setters!(into
    /// Sets the unique job name.
    with_name => name: String,
    /// Sets the logical job group key.
    with_group => group: String,
  );
  job_option_setters!(
    /// Sets the maximum number of executions.
    with_max_runs => max_runs: u64,
    /// Sets the inclusive start timestamp in UTC milliseconds.
    with_start_at_ms => start_at_ms: i64,
    /// Sets the inclusive end timestamp in UTC milliseconds.
    with_end_at_ms => end_at_ms: i64,
    /// Sets the misfire policy for repeating jobs.
    with_misfire => misfire: MisfirePolicy,
    /// Sets the per-run execution timeout (must be non-zero).
    with_run_timeout => run_timeout: Duration,
    /// Sets the maximum bounded drift-free jitter offset.
    with_jitter => jitter: Duration,
    /// Sets the timezone override for [`TimerSchedule::Cron`] jobs.
    #[cfg(feature = "cron-tz")]
    with_timezone => timezone: CronTimeZone,
    /// Sets the DST transition policy override for [`TimerSchedule::Cron`] jobs.
    #[cfg(feature = "cron-tz")]
    with_dst_policy => dst_policy: DstPolicy,
    /// Sets the failure policy for repeating jobs.
    with_failure_policy => failure_policy: FailurePolicy,
    /// Sets the consecutive failure circuit-breaker limit (must be non-zero).
    with_max_consecutive_failures => max_consecutive_failures: u64,
  );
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
  #[cfg(feature = "cron-tz")]
  InvalidTimezone,
  /// The configured failure policy or `max_consecutive_failures` in [`JobOptions`] is invalid.
  InvalidFailurePolicy,
  /// The scheduler is draining and rejecting new timer registrations.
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
      Self::Draining => "timer scheduler is draining and not accepting new jobs",
    })
  }
}
impl std::error::Error for ScheduleError {}

/// Outcome returned by [`TimerService::drain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
  /// All in-flight callbacks finished before the timeout elapsed.
  Idle,
  /// The timeout elapsed while `remaining` callbacks were still executing.
  TimedOut {
    /// Number of in-flight callbacks still running when the timeout expired.
    remaining: usize,
  },
}
impl DrainOutcome {
  /// Returns `true` if the scheduler reached the idle state with zero in-flight callbacks.
  pub const fn is_idle(self) -> bool {
    matches!(self, Self::Idle)
  }
}

struct VirtualClock {
  tokio_start: Instant,
  std_start: std::time::Instant,
  epoch_start_ms: i64,
  drift_ms: AtomicI64,
  last_sync_tokio_ms: AtomicU64,
  test_wall_offset_ms: AtomicI64,
}
impl VirtualClock {
  fn new() -> Self {
    Self {
      tokio_start: Instant::now(),
      std_start: std::time::Instant::now(),
      epoch_start_ms: cordis_core::now_epoch_ms() as i64,
      drift_ms: AtomicI64::new(0),
      last_sync_tokio_ms: AtomicU64::new(0),
      test_wall_offset_ms: AtomicI64::new(0),
    }
  }
  #[inline]
  fn tokio_elapsed_ms(&self, now: Instant) -> u64 {
    let d = now.saturating_duration_since(self.tokio_start);
    let sub_ms = if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_nanos().div_ceil(1_000_000)) };
    d.as_secs().saturating_mul(1_000).saturating_add(sub_ms)
  }
  #[inline]
  fn refresh_drift_ms(&self) -> i64 {
    let sys_ms = (cordis_core::now_epoch_ms() as i64).saturating_add(self.test_wall_offset_ms.load(Ordering::Acquire));
    let sys_elapsed = sys_ms.saturating_sub(self.epoch_start_ms);
    let std_elapsed = i64::try_from(self.std_start.elapsed().as_millis()).unwrap_or(i64::MAX);
    let measured = sys_elapsed.saturating_sub(std_elapsed);
    let prev = self.drift_ms.load(Ordering::Acquire);
    if measured.saturating_sub(prev).abs() >= CLOCK_DRIFT_DEADBAND_MS {
      self.drift_ms.store(measured, Ordering::Release);
      measured
    } else {
      prev
    }
  }
  #[inline]
  fn now_ms_at(&self, now: Instant) -> i64 {
    let tokio_ms = self.tokio_elapsed_ms(now);
    let last = self.last_sync_tokio_ms.load(Ordering::Relaxed);
    if tokio_ms.saturating_sub(last) >= CLOCK_RESYNC_THROTTLE_MS && self.last_sync_tokio_ms.compare_exchange(last, tokio_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
      self.refresh_drift_ms();
    }
    let elapsed_ms = i64::try_from(tokio_ms).unwrap_or(i64::MAX);
    self.epoch_start_ms.saturating_add(elapsed_ms).saturating_add(self.drift_ms.load(Ordering::Acquire))
  }
  #[inline]
  fn instant_to_ns(&self, inst: Instant) -> u64 {
    let ns = inst.saturating_duration_since(self.tokio_start).as_nanos().min(u128::from(WAKE_NONE - WAKE_NS_OFFSET - 1)) as u64;
    ns + WAKE_NS_OFFSET
  }
  #[inline]
  fn resync_now_ms_at(&self, now: Instant) -> (i64, i64) {
    let tokio_ms = self.tokio_elapsed_ms(now);
    self.last_sync_tokio_ms.store(tokio_ms, Ordering::Relaxed);
    let drift = self.refresh_drift_ms();
    let elapsed_ms = i64::try_from(tokio_ms).unwrap_or(i64::MAX);
    (self.epoch_start_ms.saturating_add(elapsed_ms).saturating_add(drift), drift)
  }
}

#[derive(Debug)]
struct JobExtra {
  name: Option<Arc<str>>,
  group: Option<Arc<str>>,
  opts: JobOptions,
}
impl JobExtra {
  fn from_options(mut opts: JobOptions) -> Option<Box<Self>> {
    if opts == JobOptions::default() {
      return None;
    }
    let name = opts.name.take().map(Arc::from);
    let group = opts.group.take().map(Arc::from);
    Some(Box::new(Self { name, group, opts }))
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
      .field("kind", &self.kind())
      .field("cancelled", &self.is_cancelled())
      .field("paused", &self.is_paused())
      .field("running", &self.has_flag(FLAG_RUNNING))
      .field("finished", &self.has_flag(FLAG_FINISHED))
      .field("runs", &self.runs())
      .field("error_count", &self.error_count.load(Ordering::Acquire))
      .field("consecutive_failures", &self.consecutive_failures.load(Ordering::Acquire))
      .field("extra", &self.extra)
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
  fn group(&self) -> Option<&str> {
    self.extra.as_deref().and_then(|e| e.group.as_deref())
  }
  #[inline]
  fn opts(&self) -> Option<&JobOptions> {
    self.extra.as_deref().map(|e| &e.opts)
  }
  #[inline]
  fn kind(&self) -> TimerKind {
    TimerKind::from_u8(self.kind.load(Ordering::Acquire))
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
  fn uncount_if_needed(&self, prev: u8, active_count: Option<&AtomicUsize>) {
    if prev & FLAG_COUNTED != 0 {
      if let Some(counter) = active_count {
        counter.fetch_sub(1, Ordering::AcqRel);
      } else if let Some(sched) = self.scheduler.upgrade() {
        sched.shard_for_id(self.id).active_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
  }
  #[inline]
  fn mark_evicted_and_uncount(&self, active_count: &AtomicUsize) {
    if self.transition_flags(FLAG_EVICTED, FLAG_COUNTED) & FLAG_COUNTED != 0 {
      active_count.fetch_sub(1, Ordering::AcqRel);
    }
  }
  #[inline]
  fn finish_oneshot(&self, completed_normally: bool, sched: &Scheduler) -> bool {
    let set_mask = if completed_normally { FLAG_FINISHED } else { FLAG_FINISHED | FLAG_CANCELLED };
    let prev = self.transition_flags(set_mask, FLAG_RUNNING | FLAG_COUNTED);
    self.uncount_if_needed(prev, Some(&sched.shard_for_id(self.id).active_count));
    if prev & FLAG_RUNNING != 0 && sched.running_count.fetch_sub(1, Ordering::AcqRel) == 1 {
      sched.idle_notify.notify_waiters();
    }
    if !completed_normally && prev & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
    }
    prev & FLAG_EVICTED != 0
  }
  #[inline]
  fn mark_cancelled_with(&self, active_count: Option<&AtomicUsize>) -> (bool, bool) {
    let prev = self.transition_flags(FLAG_CANCELLED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, active_count);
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
  fn mark_finished_with(&self, active_count: Option<&AtomicUsize>) -> bool {
    let prev = self.transition_flags(FLAG_FINISHED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, active_count);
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
  fn runs(&self) -> u64 {
    self.runs.load(Ordering::Acquire)
  }
  #[inline]
  fn record_success(&self, duration: Duration) {
    if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
      self.consecutive_failures.store(0, Ordering::Release);
    }
    store_duration_ms(&self.last_run_duration_ms, duration);
  }
  #[inline]
  fn record_failure(&self, err_ts_ms: i64, duration: Duration) -> u64 {
    self.error_count.store(self.error_count.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
    let streak = self.consecutive_failures.load(Ordering::Relaxed).wrapping_add(1);
    self.consecutive_failures.store(streak, Ordering::Release);
    self.last_error_at_ms.store(err_ts_ms, Ordering::Release);
    store_duration_ms(&self.last_run_duration_ms, duration);
    streak
  }
}

/// Cancellable, controllable handle returned by timer scheduling methods.
#[derive(Debug, Clone)]
pub struct TimerHandle(Option<Arc<JobState>>);
impl TimerHandle {
  #[inline]
  fn state(&self) -> Option<&JobState> {
    self.0.as_deref()
  }
  #[inline]
  fn opts(&self) -> Option<&JobOptions> {
    self.state().and_then(JobState::opts)
  }
  fn with_sched(&self, f: impl FnOnce(&Arc<Scheduler>, u64) -> bool) -> bool {
    self.state().is_some_and(|s| s.scheduler.upgrade().is_some_and(|sched| f(&sched, s.id)))
  }
  /// Returns the unique job ID (`0` for an inactive handle returned on a stale/disposed context).
  pub fn id(&self) -> u64 {
    self.state().map_or(0, |s| s.id)
  }
  /// Returns the optional unique name assigned to this timer job.
  pub fn name(&self) -> Option<&str> {
    self.state().and_then(JobState::name)
  }
  /// Returns the optional logical group assigned to this timer job.
  pub fn group(&self) -> Option<&str> {
    self.state().and_then(JobState::group)
  }
  handle_opt_getters!(
    /// Returns the optional maximum run limit configured for this timer job.
    max_runs => max_runs: u64,
    /// Returns the optional inclusive start timestamp in UTC milliseconds configured for this timer job.
    start_at => start_at_ms: i64,
    /// Returns the optional inclusive end timestamp in UTC milliseconds configured for this timer job.
    end_at => end_at_ms: i64,
    /// Returns the optional misfire policy configured for this timer job.
    misfire => misfire: MisfirePolicy,
    /// Returns the optional per-run execution timeout configured for this timer job.
    run_timeout => run_timeout: Duration,
    /// Returns the optional maximum schedule jitter configured for this timer job.
    jitter => jitter: Duration,
    /// Returns the optional timezone override configured for this timer job.
    #[cfg(feature = "cron-tz")]
    timezone => timezone: CronTimeZone,
    /// Returns the optional DST transition policy override configured for this timer job.
    #[cfg(feature = "cron-tz")]
    dst_policy => dst_policy: DstPolicy,
    /// Returns the optional failure policy configured for this timer job.
    failure_policy => failure_policy: FailurePolicy,
    /// Returns the optional consecutive failure limit configured for this timer job.
    max_consecutive_failures => max_consecutive_failures: u64,
  );
  /// Returns the kind of timer represented by this handle, or `None` if inactive at creation.
  pub fn kind(&self) -> Option<TimerKind> {
    self.state().map(JobState::kind)
  }
  /// Updates this active timer's schedule in place while preserving its ID, name, and run counter.
  pub fn reschedule(&self, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let s = self.state().ok_or(ScheduleError::UnsupportedReschedule)?;
    let sched = s.scheduler.upgrade().ok_or(ScheduleError::UnsupportedReschedule)?;
    sched.reschedule_job(s.id, schedule)
  }
  /// Cancels the scheduled timer immediately.
  pub fn cancel(&self) {
    let Some(s) = self.state() else { return };
    if s.has_flag(FLAG_EVICTED) {
      let _ = s.mark_cancelled_with(None);
      return;
    }
    let sched = s.scheduler.upgrade();
    let (changed, evicted) = s.mark_cancelled_with(sched.as_deref().map(|sc| &sc.shard_for_id(s.id).active_count));
    if !evicted && let Some(sched) = sched {
      sched.remove_job(s.id, changed);
    }
  }
  /// Alias for [`TimerHandle::cancel`].
  pub fn dispose(&self) {
    self.cancel();
  }
  /// Returns `true` if this handle has been cancelled.
  pub fn is_cancelled(&self) -> bool {
    self.state().is_none_or(JobState::is_cancelled)
  }
  /// Returns `true` if the timer job is still active (neither cancelled nor finished).
  pub fn is_active(&self) -> bool {
    self.state().is_some_and(JobState::is_active)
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
    self.state().is_some_and(JobState::is_paused)
  }
  /// Returns `true` if a callback invocation for this timer is currently executing.
  pub fn is_running(&self) -> bool {
    self.state().is_some_and(|s| s.has_flag(FLAG_RUNNING))
  }
  /// Triggers the timer immediately on demand (even while paused, without unpausing regular scheduling).
  /// Returns `true` if the trigger was accepted, or `false` if cancelled, finished, or already executing.
  pub fn trigger(&self) -> bool {
    self.with_sched(Scheduler::trigger_job)
  }
  /// Returns the next scheduled run timestamp in UTC milliseconds, or `None` if cancelled, finished, paused, or unreachable.
  pub fn next_run(&self) -> Option<i64> {
    self.state().and_then(JobState::next_run_ms)
  }
  /// Returns up to `count` upcoming scheduled run timestamps in UTC milliseconds.
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    let Some(s) = self.state().filter(|_| count > 0) else { return Vec::new() };
    let limit = match s.opts().and_then(|o| o.max_runs).map(|max| max.saturating_sub(s.runs())) {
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
      let inner = lock(&sched.shard_for_id(s.id).inner);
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
    self.state().and_then(|s| load_ts(&s.previous_run_ms))
  }
  /// Returns the total number of times this timer has fired (including on-demand [`TimerHandle::trigger`] runs).
  pub fn runs(&self) -> u64 {
    self.state().map_or(0, JobState::runs)
  }
  /// Returns the total number of failed executions (errors, panics, or timeouts) in O(1) time.
  pub fn error_count(&self) -> u64 {
    self.state().map_or(0, |s| s.error_count.load(Ordering::Acquire))
  }
  /// Returns the current consecutive failure streak (reset to `0` on success) in O(1) time.
  pub fn consecutive_failures(&self) -> u64 {
    self.state().map_or(0, |s| s.consecutive_failures.load(Ordering::Acquire))
  }
  /// Returns the UTC millisecond timestamp of the most recent failure, or `None` if no failure has occurred.
  pub fn last_error_at(&self) -> Option<i64> {
    self.state().and_then(|s| load_ts(&s.last_error_at_ms))
  }
  /// Returns the duration of the most recently completed (or failed) execution, or `None` if no run has finished yet.
  pub fn last_run_duration(&self) -> Option<Duration> {
    self.state().and_then(|s| load_ts(&s.last_run_duration_ms)).map(|ms| Duration::from_millis(ms as u64))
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
type EmptiedFiber = (FiberKey, Arc<AtomicUsize>);
type EvictedJob = (JobRecord, Option<EmptiedFiber>);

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

#[inline]
fn is_wall_clock_job(body: &JobBody, opts: Option<&JobOptions>) -> bool {
  matches!(body, JobBody::Cron { .. }) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some())
}

#[inline]
fn list_link_head(slots: &mut [Slot], head: &mut u32, slot: u32, set_prev: impl FnOnce(&mut JobRecord, u32)) -> u32 {
  let old_head = *head;
  *head = slot;
  if old_head != NONE_SLOT
    && let Some(Slot::Occupied(h)) = slots.get_mut(old_head as usize)
  {
    set_prev(h, slot);
  }
  old_head
}

#[inline]
fn list_unlink(slots: &mut [Slot], slot: u32, prev: u32, next: u32, head: Option<&mut u32>, set_prev: impl FnOnce(&mut JobRecord, u32), set_next: impl FnOnce(&mut JobRecord, u32)) -> bool {
  if prev != NONE_SLOT {
    if let Some(Slot::Occupied(p)) = slots.get_mut(prev as usize) {
      set_next(p, next);
    }
  } else if let Some(h) = head
    && *h == slot
  {
    *h = next;
  }
  if next != NONE_SLOT
    && let Some(Slot::Occupied(n)) = slots.get_mut(next as usize)
  {
    set_prev(n, prev);
  }
  prev == NONE_SLOT && next == NONE_SLOT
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
  group_prev: u32,
  group_next: u32,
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

struct ListEntry {
  head: u32,
  len: u32,
}

struct FiberList {
  head: u32,
  len: u32,
  shared: Option<Arc<AtomicUsize>>,
}

struct ShardInner {
  slots: Vec<Slot>,
  free_head: u32,
  active_head: u32,
  active_len: usize,
  wall_clock_jobs: usize,
  next_seq: u64,
  last_wake_ns: u64,
  overflow_slots: FastMap<u64, usize>,
  by_name: FastMap<Arc<str>, usize>,
  fibers: FastMap<FiberKey, FiberList>,
  last_fiber: Option<(FiberKey, Arc<AtomicUsize>)>,
  groups: FastMap<Arc<str>, ListEntry>,
  heap: TimerHeap,
  immediate_triggers: VecDeque<u64>,
}

impl Default for ShardInner {
  fn default() -> Self {
    Self {
      slots: Vec::new(),
      free_head: NONE_SLOT,
      active_head: NONE_SLOT,
      active_len: 0,
      wall_clock_jobs: 0,
      next_seq: 1,
      last_wake_ns: WAKE_NONE,
      overflow_slots: FastMap::default(),
      by_name: FastMap::default(),
      fibers: FastMap::default(),
      last_fiber: None,
      groups: FastMap::default(),
      heap: TimerHeap::default(),
      immediate_triggers: VecDeque::new(),
    }
  }
}

impl ShardInner {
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

  #[allow(clippy::too_many_arguments)]
  fn insert_job(
    &mut self, shard: &Shard, shard_idx: usize, sched: &Arc<Scheduler>, ctx: Context, fiber_key: FiberKey, body: JobBody, extra: Option<Box<JobExtra>>, signal: AbortSignal,
  ) -> (usize, Arc<JobState>, bool) {
    let slot = self.alloc_slot();
    let seq = self.next_seq;
    self.next_seq = seq.wrapping_add(1).max(1);
    let shard_bits = (shard_idx as u64) << SLOT_BITS;
    let id = if slot < SLOT_MASK as usize {
      (seq << SEQ_SHIFT) | shard_bits | (slot as u64)
    } else {
      let overflow_id = (seq << SEQ_SHIFT) | shard_bits | SLOT_MASK;
      self.overflow_slots.insert(overflow_id, slot);
      overflow_id
    };
    let state = Arc::new(JobState::new(id, fiber_key, body.kind(), extra, signal, sched));
    shard.active_count.fetch_add(1, Ordering::AcqRel);

    let (old_head, shard_first_for_fiber) = match self.fibers.entry(fiber_key) {
      std::collections::hash_map::Entry::Occupied(mut e) => {
        let entry = e.get_mut();
        entry.len = entry.len.saturating_add(1);
        let old = list_link_head(&mut self.slots, &mut entry.head, slot as u32, |r, v| r.fiber_prev = v);
        (old, false)
      }
      std::collections::hash_map::Entry::Vacant(e) => {
        let reused = if let Some((cached_fk, ref shared)) = self.last_fiber
          && cached_fk == fiber_key
          && {
            let mut cur = shared.load(Ordering::Acquire);
            loop {
              if cur == 0 {
                break false;
              }
              match shared.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break true,
                Err(actual) => cur = actual,
              }
            }
          } {
          Some(Arc::clone(shared))
        } else {
          None
        };
        let needs_reg = reused.is_none();
        e.insert(FiberList { head: slot as u32, len: 1, shared: reused });
        (NONE_SLOT, needs_reg)
      }
    };

    if let Some(ref ex) = state.extra
      && let Some(ref name) = ex.name
    {
      self.by_name.insert(Arc::clone(name), slot);
    }

    let old_group = if let Some(ref ex) = state.extra
      && let Some(ref g) = ex.group
    {
      match self.groups.entry(Arc::clone(g)) {
        std::collections::hash_map::Entry::Occupied(mut e) => {
          let entry = e.get_mut();
          entry.len = entry.len.saturating_add(1);
          list_link_head(&mut self.slots, &mut entry.head, slot as u32, |r, v| r.group_prev = v)
        }
        std::collections::hash_map::Entry::Vacant(e) => {
          e.insert(ListEntry { head: slot as u32, len: 1 });
          shard.group_count.fetch_add(1, Ordering::Release);
          NONE_SLOT
        }
      }
    } else {
      NONE_SLOT
    };

    let old_active = list_link_head(&mut self.slots, &mut self.active_head, slot as u32, |r, v| r.active_prev = v);
    if is_wall_clock_job(&body, state.opts()) {
      self.wall_clock_jobs += 1;
      shard.wall_clock_jobs.store(self.wall_clock_jobs, Ordering::Release);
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
      group_prev: NONE_SLOT,
      group_next: old_group,
      logical_deadline: None,
      remaining: Duration::ZERO,
      has_paused_rem: false,
      trigger_queued: false,
    };
    self.slots[slot] = Slot::Occupied(record);
    self.active_len += 1;
    (slot, state, shard_first_for_fiber)
  }

  #[inline]
  fn release_fiber_entry(&mut self, fk: FiberKey, entry: FiberList) -> Option<EmptiedFiber> {
    let shared = entry.shared?;
    if shared.fetch_sub(1, Ordering::AcqRel) == 1 {
      if self.last_fiber.as_ref().is_some_and(|(k, _)| *k == fk) {
        self.last_fiber = None;
      }
      Some((fk, shared))
    } else {
      self.last_fiber = Some((fk, shared));
      None
    }
  }

  #[inline]
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord) -> Option<EmptiedFiber> {
    let fk = record.state.fiber_key;
    let empty = {
      let head = self.fibers.get_mut(&fk).map(|f| {
        f.len = f.len.saturating_sub(1);
        &mut f.head
      });
      list_unlink(&mut self.slots, slot as u32, record.fiber_prev, record.fiber_next, head, |r, v| r.fiber_prev = v, |r, v| r.fiber_next = v)
    };
    if empty && let Some(entry) = self.fibers.remove(&fk) { self.release_fiber_entry(fk, entry) } else { None }
  }

  #[inline]
  fn cleanup_evicted_maps(&mut self, shard: &Shard, slot: usize, record: &JobRecord, unlink_group: bool) {
    if slot < NONE_SLOT as usize {
      self.free_head = slot as u32;
    }
    let _ = list_unlink(&mut self.slots, slot as u32, record.active_prev, record.active_next, Some(&mut self.active_head), |r, v| r.active_prev = v, |r, v| r.active_next = v);
    self.active_len -= 1;
    if is_wall_clock_job(&record.body, record.state.opts()) {
      self.wall_clock_jobs -= 1;
      shard.wall_clock_jobs.store(self.wall_clock_jobs, Ordering::Release);
    }
    if slot >= SLOT_MASK as usize {
      self.overflow_slots.remove(&record.state.id);
    }
    if let Some(name) = record.state.name()
      && self.by_name.get(name) == Some(&slot)
    {
      self.by_name.remove(name);
    }
    if unlink_group && let Some(group) = record.state.group() {
      let empty = {
        let head = self.groups.get_mut(group).map(|g| {
          g.len = g.len.saturating_sub(1);
          &mut g.head
        });
        list_unlink(&mut self.slots, slot as u32, record.group_prev, record.group_next, head, |r, v| r.group_prev = v, |r, v| r.group_next = v)
      };
      if empty && self.groups.remove(group).is_some() {
        shard.group_count.fetch_sub(1, Ordering::Release);
      }
    }
  }

  fn evict_slot(&mut self, shard: &Shard, slot: usize) -> Option<(EvictedJob, bool)> {
    let prev_free = self.free_head;
    let record = self.slots.get_mut(slot)?.take_occupied(prev_free)?;
    let was_top = if record.heap_idx != NONE_SLOT { self.heap_remove_at(record.heap_idx as usize) } else { false };
    self.cleanup_evicted_maps(shard, slot, &record, true);
    record.state.mark_evicted_and_uncount(&shard.active_count);
    let fiber_emptied = self.unlink_fiber_slot(slot, &record);
    Some(((record, fiber_emptied), was_top))
  }

  #[inline]
  fn batch_mark_heap(&mut self, heap_idx: u32, marked: &mut usize, first_heap: &mut u32) {
    if heap_idx == NONE_SLOT {
      return;
    }
    if *marked == 0 {
      *first_heap = heap_idx;
    } else {
      if *marked == 1
        && let Some(s) = self.heap.slots.get_mut(*first_heap as usize)
      {
        *s = NONE_SLOT;
      }
      if let Some(s) = self.heap.slots.get_mut(heap_idx as usize) {
        *s = NONE_SLOT;
      }
    }
    *marked += 1;
  }

  #[inline]
  fn batch_finish_heap(&mut self, marked: usize, first_heap: u32) {
    if self.is_empty() {
      self.heap.clear();
    } else if marked == 1 {
      let _ = self.heap_remove_at(first_heap as usize);
    } else if marked > 1 {
      self.heap_compact_marked();
    }
  }

  fn realign_wall_clock_jobs(&mut self, now: Instant, now_ms: i64) {
    if self.wall_clock_jobs == 0 {
      return;
    }
    let mut cur = self.active_head;
    while cur != NONE_SLOT {
      let slot = cur as usize;
      let next = match self.slots.get(slot) {
        Some(Slot::Occupied(j)) => j.active_next,
        _ => break,
      };
      let realign = match self.slots.get_mut(slot) {
        Some(Slot::Occupied(j)) if j.state.is_active() && !j.state.is_paused() && !j.state.has_flag(FLAG_RUNNING) => match &j.body {
          JobBody::Cron { state, .. } if state.next_target_ms != NONE_TS => {
            let delay = if !j.state.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(state.next_target_ms.saturating_sub(now_ms).max(0) as u64) };
            Some(set_job_chunk(j, now, delay))
          }
          JobBody::After(_) | JobBody::Every { .. } => {
            let opts = j.state.opts();
            let start_at = opts.and_then(|o| o.start_at_ms);
            let has_end = opts.is_some_and(|o| o.end_at_ms.is_some());
            if has_end && !j.state.is_within_end_at(now_ms) {
              // Wall clock stepped past end_at_ms: wake immediately to evict without firing.
              let (h_idx, dl) = set_job_chunk(j, now, Duration::ZERO);
              if matches!(j.body, JobBody::Every { .. }) {
                j.logical_deadline = dl;
              }
              Some((h_idx, dl))
            } else if let Some(start) = start_at
              && let Some(target) = load_ts(&j.state.next_run_ms)
              && (now_ms < start || target == start)
            {
              // Waiting for start_at_ms wall-clock gate: realign to start_at_ms.
              let target_ms = target.max(start);
              let delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
              let (h_idx, dl) = set_job_chunk(j, now, delay);
              if matches!(j.body, JobBody::Every { .. }) {
                j.logical_deadline = if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) };
              }
              Some((h_idx, dl))
            } else if has_end {
              // Relative timer still within end_at_ms: preserve monotonic deadline, refresh wall-clock next_run_ms.
              let heap_rem = if j.heap_idx != NONE_SLOT { self.heap.deadlines[j.heap_idx as usize].saturating_duration_since(now) } else { Duration::ZERO };
              let rem_dl = heap_rem.saturating_add(j.remaining);
              let updated_next = delay_to_ms(rem_dl).and_then(|ms| now_ms.checked_add(ms));
              j.state.set_next_run_ms(updated_next);
              None
            } else {
              None
            }
          }
          _ => None,
        },
        _ => None,
      };
      if let Some((h_idx, dl)) = realign {
        let _ = self.apply_chunk_to_heap(slot, h_idx, dl);
      }
      cur = next;
    }
  }

  fn cancel_and_evict_slot(&mut self, shard: &Shard, slot: usize) -> Option<(EvictedJob, bool)> {
    if let Some(Slot::Occupied(job)) = self.slots.get(slot) {
      let _ = job.state.mark_cancelled_with(Some(&shard.active_count));
      let _ = job.state.mark_finished_with(Some(&shard.active_count));
    }
    self.evict_slot(shard, slot)
  }

  #[inline]
  fn apply_chunk_to_heap(&mut self, slot: usize, h_idx: u32, deadline_opt: Option<Instant>) -> Option<Instant> {
    if let Some(deadline) = deadline_opt {
      self.heap_upsert_at(slot, h_idx, deadline);
    } else if h_idx != NONE_SLOT {
      let _ = self.heap_remove_slot(slot);
    }
    deadline_opt
  }

  #[inline]
  fn schedule_chunk(&mut self, slot: usize, now: Instant, delay: Duration) -> Option<Instant> {
    let job = self.get_slot_mut(slot)?;
    let (h_idx, dl) = set_job_chunk(job, now, delay);
    self.apply_chunk_to_heap(slot, h_idx, dl)
  }

  #[inline]
  fn schedule_cron(&mut self, slot: usize, now: Instant, now_ms: i64, cursor_ms: i64) -> Option<Option<Instant>> {
    let job = self.get_slot_mut(slot)?;
    let JobBody::Cron { state, .. } = &mut job.body else { return None };
    let effective_cursor = job.state.opts().and_then(|o| o.start_at_ms).map_or(cursor_ms, |start| cursor_ms.max(start.saturating_sub(1)));
    let next = state.schedule.next_utc_millis_after(effective_cursor).filter(|&ts| job.state.is_within_end_at(ts));
    state.next_target_ms = next.unwrap_or(NONE_TS);
    job.state.set_next_run_ms(next);
    let target_ms = next?;
    let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
    let jitter = compute_bounded_jitter(&job.state, now_ms, Some(target_ms));
    let (h_idx, dl) = set_job_chunk(job, now, base_delay.saturating_add(jitter));
    Some(self.apply_chunk_to_heap(slot, h_idx, dl))
  }

  #[inline]
  fn schedule_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, next: NextSchedule) -> Option<EvictedJob> {
    let scheduled_deadline = match next {
      NextSchedule::Delay { delay: d, logical } => {
        let step = self.get_slot_mut(slot).and_then(|j| {
          let mut target_ms = delay_to_ms(d).and_then(|ms| now_ms.checked_add(ms));
          let (h_idx, dl) = if let Some(opts) = j.state.opts() {
            if opts.max_runs.is_some_and(|max| j.state.runs() >= max) {
              return None;
            }
            let mut eff = d;
            let mut logical_dl = logical.or_else(|| now.checked_add(d));
            if let Some(start) = opts.start_at_ms
              && target_ms.is_some_and(|ts| ts < start)
            {
              target_ms = Some(start);
              eff = Duration::from_millis(start.saturating_sub(now_ms).max(0) as u64);
              logical_dl = now.checked_add(eff);
            }
            if let Some(end) = opts.end_at_ms
              && target_ms.is_none_or(|ts| ts > end)
            {
              j.state.set_next_run_ms(None);
              return None;
            }
            j.logical_deadline = logical_dl;
            let jitter = compute_bounded_jitter(&j.state, now_ms, target_ms);
            set_job_chunk(j, now, eff.saturating_add(jitter))
          } else {
            let (h_idx, dl) = set_job_chunk(j, now, d);
            j.logical_deadline = logical.or_else(|| if d <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(d) });
            (h_idx, dl)
          };
          j.state.set_next_run_ms(target_ms);
          Some((h_idx, dl))
        });
        step.map(|(h_idx, dl)| self.apply_chunk_to_heap(slot, h_idx, dl))
      }
      NextSchedule::Cron(cursor) => {
        if self.slots.get(slot).is_some_and(|s| matches!(s, Slot::Occupied(j) if j.state.has_reached_max_runs())) {
          None
        } else {
          self.schedule_cron(slot, now, now_ms, cursor)
        }
      }
      NextSchedule::Evict => None,
    };
    if scheduled_deadline.is_some() {
      None
    } else {
      if let Some(Slot::Occupied(j)) = self.slots.get(slot) {
        let _ = j.state.mark_finished_with(Some(&shard.active_count));
      }
      self.evict_slot(shard, slot).map(|(ev, _)| ev)
    }
  }
}

enum NextSchedule {
  Delay { delay: Duration, logical: Option<Instant> },
  Cron(i64),
  Evict,
}

#[repr(align(64))]
struct Shard {
  inner: Mutex<ShardInner>,
  active_count: AtomicUsize,
  wall_clock_jobs: AtomicUsize,
  group_count: AtomicUsize,
  next_wake_ns: AtomicU64,
  applied_drift_ms: AtomicI64,
  has_pending_evictions: AtomicBool,
  pending_evictions: Mutex<Vec<u64>>,
}

impl Default for Shard {
  fn default() -> Self {
    Self {
      inner: Mutex::new(ShardInner::default()),
      active_count: AtomicUsize::new(0),
      wall_clock_jobs: AtomicUsize::new(0),
      group_count: AtomicUsize::new(0),
      next_wake_ns: AtomicU64::new(WAKE_NONE),
      applied_drift_ms: AtomicI64::new(0),
      has_pending_evictions: AtomicBool::new(false),
      pending_evictions: Mutex::new(Vec::new()),
    }
  }
}

impl Shard {
  #[inline]
  fn sync_wake_ns(&self, inner: &mut ShardInner, clock: &VirtualClock) -> (u64, bool) {
    let ns = if !inner.immediate_triggers.is_empty() {
      WAKE_IMMEDIATE
    } else if let Some(dl) = inner.heap.peek_deadline() {
      clock.instant_to_ns(dl)
    } else {
      WAKE_NONE
    };
    let earlier = ns < inner.last_wake_ns;
    if ns != inner.last_wake_ns {
      inner.last_wake_ns = ns;
      self.next_wake_ns.store(ns, if earlier { Ordering::SeqCst } else { Ordering::Release });
    }
    (ns, earlier)
  }

  #[inline]
  fn has_pending_evictions(&self) -> bool {
    self.has_pending_evictions.load(Ordering::Acquire)
  }

  fn take_pending_evictions(&self, ids_buf: &mut Vec<u64>) {
    if !self.has_pending_evictions() {
      return;
    }
    ids_buf.clear();
    let mut pending = lock(&self.pending_evictions);
    self.has_pending_evictions.store(false, Ordering::Release);
    std::mem::swap(&mut *pending, ids_buf);
  }

  fn apply_pending_evictions(&self, inner: &mut ShardInner, ids: &mut Vec<u64>, out: &mut Vec<EvictedJob>) {
    for &job_id in ids.iter() {
      if let Some((slot, _)) = inner.get_by_id(job_id)
        && let Some((ev, _)) = inner.evict_slot(self, slot)
      {
        out.push(ev);
      }
    }
    ids.clear();
  }
}

#[derive(Default)]
struct DriverState {
  active_driver: Option<u64>,
  next_driver_gen: u64,
  removed: bool,
}

struct FiberSubEntry {
  refs: Arc<AtomicUsize>,
  sub: Option<AbortSubscription>,
}

#[repr(align(64))]
struct DriverWakeAtomics {
  notified: AtomicBool,
  sleep_ns: AtomicU64,
}

struct Scheduler {
  runtime_id: RuntimeId,
  runtime: RuntimeHandle,
  notify: Notify,
  idle_notify: Notify,
  clock: VirtualClock,
  running_count: AtomicUsize,
  draining: AtomicBool,
  removed: AtomicBool,
  driver_active: AtomicBool,
  driver_wake: DriverWakeAtomics,
  driver: Mutex<DriverState>,
  fiber_subs: Mutex<FastMap<FiberKey, FiberSubEntry>>,
  shards: [Shard; NUM_SHARDS],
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
        idle_notify: Notify::new(),
        clock: VirtualClock::new(),
        running_count: AtomicUsize::new(0),
        draining: AtomicBool::new(false),
        removed: AtomicBool::new(false),
        driver_active: AtomicBool::new(false),
        driver_wake: DriverWakeAtomics { notified: AtomicBool::new(false), sleep_ns: AtomicU64::new(WAKE_AWAKE) },
        driver: Mutex::new(DriverState::default()),
        fiber_subs: Mutex::new(FastMap::default()),
        shards: std::array::from_fn(|_| Shard::default()),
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
  let Some(opts) = state.opts() else { return Duration::ZERO };
  let Some(mut max_jitter) = opts.jitter.filter(|d| !d.is_zero()) else { return Duration::ZERO };
  if let (Some(end), Some(target)) = (opts.end_at_ms, target_ms) {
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
fn set_job_chunk(job: &mut JobRecord, now: Instant, delay: Duration) -> (u32, Option<Instant>) {
  job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
  let (deadline_opt, extra_rem) = if delay <= MAX_SLEEP_CHUNK {
    (now.checked_add(delay), Duration::ZERO)
  } else if let Some(dl) = now.checked_add(MAX_SLEEP_CHUNK) {
    (Some(dl), delay.saturating_sub(MAX_SLEEP_CHUNK))
  } else {
    (None, Duration::ZERO)
  };
  job.remaining = extra_rem;
  job.has_paused_rem = false;
  (job.heap_idx, deadline_opt)
}

#[inline]
fn delay_to_ms(d: Duration) -> Option<i64> {
  let sub = if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_millis()) };
  d.as_secs().checked_mul(1_000).and_then(|ms| ms.checked_add(sub)).and_then(|ms| i64::try_from(ms).ok())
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
      self.sched.clear_running(&self.state);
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
  let shard_idx = match extra.as_deref().and_then(|e| e.name.as_deref()) {
    Some(name) => name_shard_idx(name),
    None => current_shard_idx(),
  };

  enum Step {
    Retry(JobBody, Option<Box<JobExtra>>),
    Ok { state: Arc<JobState>, wake_ns: u64, earlier: bool, evicted_now: bool, shard_first_for_fiber: bool },
    Err(ScheduleError),
  }

  loop {
    let sched = get_or_create_scheduler_for(&handle);
    let shard = &sched.shards[shard_idx];
    let now = Instant::now();
    let now_ms = sched.clock.now_ms_at(now);
    let next_sched = if use_cron_clock {
      NextSchedule::Cron(now_ms)
    } else if let Some(delay) = initial_delay {
      NextSchedule::Delay { delay, logical: None }
    } else {
      NextSchedule::Evict
    };

    // Drain pending evictions BEFORE acquiring shard.inner (zero nested mutexes).
    let mut pending_ids = Vec::new();
    shard.take_pending_evictions(&mut pending_ids);

    let mut stale_evicted = None;
    let mut evicted = None;
    let mut pending_evicted = Vec::new();

    let step = {
      let mut inner = lock(&shard.inner);
      if sched.removed.load(Ordering::Acquire) {
        Step::Retry(body, extra)
      } else {
        if !pending_ids.is_empty() {
          shard.apply_pending_evictions(&mut inner, &mut pending_ids, &mut pending_evicted);
        }
        let mut dup_err = false;
        if let Some(name) = extra.as_deref().and_then(|e| e.name.as_deref())
          && let Some(&existing_slot) = inner.by_name.get(name)
        {
          if let Some(Slot::Occupied(existing)) = inner.slots.get(existing_slot)
            && existing.state.is_active()
            && is_context_live(&existing.ctx)
          {
            dup_err = true;
          } else {
            stale_evicted = inner.cancel_and_evict_slot(shard, existing_slot).map(|(ev, _)| ev);
            inner.by_name.remove(name);
          }
        }
        if dup_err {
          let _ = shard.sync_wake_ns(&mut inner, &sched.clock);
          Step::Err(ScheduleError::DuplicateName)
        } else if sched.draining.load(Ordering::Acquire) {
          let _ = shard.sync_wake_ns(&mut inner, &sched.clock);
          Step::Err(ScheduleError::Draining)
        } else if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
          let _ = shard.sync_wake_ns(&mut inner, &sched.clock);
          Step::Err(ScheduleError::InactiveContext)
        } else {
          let (slot, state, shard_first) = inner.insert_job(shard, shard_idx, &sched, ctx.clone(), fk, body, extra, signal.clone());
          let ev = inner.schedule_or_evict(shard, slot, now, now_ms, next_sched);
          let evicted_now = ev.is_some();
          evicted = ev;
          let (wake_ns, earlier) = shard.sync_wake_ns(&mut inner, &sched.clock);
          Step::Ok { state, wake_ns, earlier, evicted_now, shard_first_for_fiber: shard_first && !evicted_now }
        }
      }
    };

    if !pending_evicted.is_empty() {
      sched.finalize_evictions(pending_evicted.into_iter().chain(stale_evicted).chain(evicted));
    } else {
      if let Some(ev) = stale_evicted {
        sched.finalize_eviction_one(ev);
      }
      if let Some(ev) = evicted {
        sched.finalize_eviction_one(ev);
      }
    }

    let (state, wake_ns, earlier, evicted_now, shard_first_for_fiber) = match step {
      Step::Retry(b, e) => {
        body = b;
        extra = e;
        continue;
      }
      Step::Err(err) => {
        if !sched.is_any_active() {
          if sched.driver_active.load(Ordering::Acquire) {
            sched.wake_driver_if_needed();
          } else {
            sched.prune_if_idle();
          }
        }
        return Err(err);
      }
      Step::Ok { state, wake_ns, earlier, evicted_now, shard_first_for_fiber } => (state, wake_ns, earlier, evicted_now, shard_first_for_fiber),
    };

    if shard_first_for_fiber {
      let shared = sched.register_fiber_shard(fk, &signal);
      sched.attach_fiber_ref(shard, fk, shared);
      if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
        sched.cancel_fiber(fk);
        if !sched.driver_active.load(Ordering::Acquire) {
          sched.prune_if_idle();
        }
        return Err(ScheduleError::InactiveContext);
      }
    }

    if evicted_now {
      if !sched.is_any_active() {
        if sched.driver_active.load(Ordering::Acquire) {
          sched.wake_driver_if_needed();
        } else {
          sched.prune_if_idle();
        }
      }
    } else if earlier || !sched.driver_active.load(Ordering::Acquire) {
      sched.maybe_wake_driver(wake_ns);
    }
    return Ok(TimerHandle(Some(state)));
  }
}

fn validate_options(#[cfg(feature = "cron-tz")] mut options: JobOptions, #[cfg(not(feature = "cron-tz"))] options: JobOptions) -> Result<Option<Box<JobExtra>>, ScheduleError> {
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
  #[cfg(feature = "cron-tz")]
  if let Some(tz) = options.timezone {
    options.timezone = Some(tz.validate().map_err(|_| ScheduleError::InvalidTimezone)?);
  }
  Ok(JobExtra::from_options(options))
}

impl Scheduler {
  #[inline]
  fn shard_for_id(&self, job_id: u64) -> &Shard {
    &self.shards[shard_idx_of(job_id)]
  }

  #[inline]
  fn is_any_active(&self) -> bool {
    self.shards.iter().any(|s| s.active_count.load(Ordering::Acquire) > 0)
  }

  #[inline]
  fn total_active_count(&self) -> usize {
    self.shards.iter().map(|s| s.active_count.load(Ordering::Acquire)).sum()
  }

  fn ensure_driver_started(self: &Arc<Self>) {
    let driver_gen = {
      let mut drv = lock(&self.driver);
      if drv.removed {
        return;
      }
      if drv.active_driver.is_none() {
        drv.next_driver_gen = drv.next_driver_gen.wrapping_add(1);
        let gen_id = drv.next_driver_gen;
        drv.active_driver = Some(gen_id);
        self.driver_wake.notified.store(true, Ordering::Release);
        self.driver_active.store(true, Ordering::Release);
        self.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::SeqCst);
        Some(gen_id)
      } else {
        drop(drv);
        self.wake_driver_if_needed();
        return;
      }
    };
    if let Some(driver_gen) = driver_gen {
      self.spawn_driver(driver_gen);
    }
  }

  #[inline]
  fn wake_driver_if_needed(&self) {
    if self.driver_active.load(Ordering::Acquire) && !self.driver_wake.notified.swap(true, Ordering::AcqRel) {
      self.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::Release);
      self.notify.notify_one();
    }
  }

  #[inline]
  fn maybe_wake_driver(self: &Arc<Self>, wake_ns: u64) {
    if !self.driver_active.load(Ordering::Acquire) {
      self.ensure_driver_started();
    } else if wake_ns < self.driver_wake.sleep_ns.load(Ordering::SeqCst) {
      self.wake_driver_if_needed();
    }
  }

  fn spawn_driver(self: &Arc<Self>, driver_gen: u64) {
    let guard = DriverDropGuard { sched: Arc::clone(self), driver_gen, disarmed: false };
    self.runtime.spawn(driver_loop(guard));
  }

  fn register_fiber_shard(self: &Arc<Self>, fk: FiberKey, signal: &AbortSignal) -> Arc<AtomicUsize> {
    let (refs, needs_sub) = {
      let mut subs = lock(&self.fiber_subs);
      let entry = subs.entry(fk).or_insert_with(|| FiberSubEntry { refs: Arc::new(AtomicUsize::new(0)), sub: None });
      let prev = entry.refs.fetch_add(1, Ordering::AcqRel);
      if prev == 0 && entry.sub.is_some() {
        // Fresh generation after an in-flight teardown on a stale Arc: replace entry.
        entry.refs = Arc::new(AtomicUsize::new(1));
        entry.sub = None;
      }
      (Arc::clone(&entry.refs), entry.sub.is_none())
    };
    if !needs_sub {
      return refs;
    }
    let abort_sched = Arc::downgrade(self);
    let abort_sub = signal.on_abort_scoped(move || {
      if let Some(sched) = abort_sched.upgrade() {
        sched.cancel_fiber(fk);
      }
    });
    let unused_sub = if signal.is_aborted() {
      Some(abort_sub)
    } else {
      let mut subs = lock(&self.fiber_subs);
      if !self.removed.load(Ordering::Acquire)
        && !signal.is_aborted()
        && let Some(entry) = subs.get_mut(&fk)
        && Arc::ptr_eq(&entry.refs, &refs)
        && entry.refs.load(Ordering::Acquire) > 0
        && entry.sub.is_none()
      {
        entry.sub = Some(abort_sub);
        None
      } else {
        Some(abort_sub)
      }
    };
    drop(unused_sub);
    refs
  }

  fn attach_fiber_ref(&self, shard: &Shard, fk: FiberKey, refs: Arc<AtomicUsize>) {
    let unused = {
      let mut inner = lock(&shard.inner);
      if let Some(entry) = inner.fibers.get_mut(&fk)
        && entry.shared.is_none()
      {
        entry.shared = Some(refs);
        None
      } else {
        Some(refs)
      }
    };
    if let Some(refs) = unused
      && refs.fetch_sub(1, Ordering::AcqRel) == 1
    {
      self.unregister_fiber_one(fk, refs);
    }
  }

  #[inline]
  fn unregister_fiber_one(&self, fk: FiberKey, refs: Arc<AtomicUsize>) {
    let dropped_sub = {
      let mut subs = lock(&self.fiber_subs);
      if subs.get(&fk).is_some_and(|e| Arc::ptr_eq(&e.refs, &refs) && e.refs.load(Ordering::Acquire) == 0) { subs.remove(&fk).and_then(|e| e.sub) } else { None }
    };
    drop(dropped_sub);
  }

  fn unregister_fiber_batch(&self, keys: impl IntoIterator<Item = EmptiedFiber>) {
    let mut dropped_subs = Vec::new();
    {
      let mut subs = lock(&self.fiber_subs);
      for (fk, refs) in keys {
        if subs.get(&fk).is_some_and(|e| Arc::ptr_eq(&e.refs, &refs) && e.refs.load(Ordering::Acquire) == 0)
          && let Some(sub) = subs.remove(&fk).and_then(|e| e.sub)
        {
          dropped_subs.push(sub);
        }
      }
    }
    drop(dropped_subs);
  }

  #[inline]
  fn finalize_eviction_one(&self, (rec, emptied): EvictedJob) {
    if let Some((fk, refs)) = emptied {
      self.unregister_fiber_one(fk, refs);
    }
    drop(rec);
  }

  fn finalize_evictions(&self, evicted: impl IntoIterator<Item = EvictedJob>) {
    let mut records = Vec::new();
    let mut emptied_fibers = Vec::new();
    for (rec, emptied) in evicted {
      if let Some(ef) = emptied {
        emptied_fibers.push(ef);
      }
      records.push(rec);
    }
    if !emptied_fibers.is_empty() {
      self.unregister_fiber_batch(emptied_fibers);
    }
    drop(records);
  }

  fn enqueue_completed_oneshot(self: &Arc<Self>, job_id: u64) {
    let shard = self.shard_for_id(job_id);
    let hit_threshold = {
      let mut pending = lock(&shard.pending_evictions);
      let was_empty = pending.is_empty();
      pending.push(job_id);
      if was_empty {
        shard.has_pending_evictions.store(true, Ordering::Release);
      }
      pending.len() == PENDING_EVICT_WAKE_THRESHOLD
    };
    if hit_threshold || !self.is_any_active() {
      self.wake_driver_if_needed();
    }
  }

  #[inline]
  fn mark_running(&self, state: &JobState) {
    if state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0 {
      self.running_count.fetch_add(1, Ordering::AcqRel);
    }
  }

  #[inline]
  fn clear_running(&self, state: &JobState) {
    if state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING != 0 && self.running_count.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.idle_notify.notify_waiters();
    }
  }

  #[inline]
  fn run_shard_drained<R>(self: &Arc<Self>, shard_idx: usize, f: impl FnOnce(&Shard, &mut ShardInner) -> (R, Option<EvictedJob>, bool)) -> R {
    let shard = &self.shards[shard_idx];
    let mut pending_ids = Vec::new();
    shard.take_pending_evictions(&mut pending_ids);
    let mut pending_evicted = Vec::new();
    let (res, evicted, wake_ns, earlier, should_wake, maybe_empty) = {
      let mut inner = lock(&shard.inner);
      if !pending_ids.is_empty() {
        shard.apply_pending_evictions(&mut inner, &mut pending_ids, &mut pending_evicted);
      }
      let (res, evicted, want_wake) = f(shard, &mut inner);
      let (wake_ns, earlier) = shard.sync_wake_ns(&mut inner, &self.clock);
      let maybe_empty = inner.is_empty();
      (res, evicted, wake_ns, earlier, want_wake, maybe_empty)
    };
    let had_pending = !pending_evicted.is_empty();
    if had_pending {
      self.finalize_evictions(pending_evicted.into_iter().chain(evicted));
    } else if let Some(ev) = evicted {
      self.finalize_eviction_one(ev);
    }
    if should_wake {
      if wake_ns != WAKE_NONE {
        if earlier || !self.driver_active.load(Ordering::Acquire) {
          self.maybe_wake_driver(wake_ns);
        }
      } else if maybe_empty && !self.is_any_active() {
        self.wake_driver_if_needed();
      }
    } else if maybe_empty && had_pending && !self.is_any_active() {
      self.wake_driver_if_needed();
    }
    res
  }

  fn remove_job(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let shard_idx = shard_idx_of(job_id);
    self.run_shard_drained(shard_idx, |shard, inner| {
      let (evicted, was_top) = if let Some((slot, _)) = inner.get_by_id(job_id) {
        match inner.evict_slot(shard, slot) {
          Some((ev, top)) => (Some(ev), top),
          None => (None, false),
        }
      } else {
        (None, false)
      };
      ((), evicted, notify_driver && (was_top || inner.is_empty()))
    });
  }

  fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let shard_idx = name_shard_idx(name);
    self.run_shard_drained(shard_idx, |shard, inner| {
      let Some(&slot) = inner.by_name.get(name) else {
        return (false, None, false);
      };
      let Some(Slot::Occupied(rec)) = inner.slots.get(slot) else {
        return (false, None, false);
      };
      if !rec.state.is_active() {
        return (false, None, false);
      }
      let (changed, _) = rec.state.mark_cancelled_with(Some(&shard.active_count));
      let (evicted, was_top) = match inner.evict_slot(shard, slot) {
        Some((ev, top)) => (Some(ev), top),
        None => (None, false),
      };
      (changed, evicted, changed && (was_top || inner.is_empty()))
    })
  }

  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let mut all_evicted = Vec::new();
    let mut emptied_fibers = Vec::new();
    for shard in &self.shards {
      if shard.active_count.load(Ordering::Acquire) == 0 && !shard.has_pending_evictions() {
        continue;
      }
      let mut pending_ids = Vec::new();
      shard.take_pending_evictions(&mut pending_ids);
      let mut inner = lock(&shard.inner);
      if !pending_ids.is_empty() {
        shard.apply_pending_evictions(&mut inner, &mut pending_ids, &mut all_evicted);
      }
      if let Some(entry) = inner.fibers.remove(&fiber_key) {
        all_evicted.reserve(entry.len as usize);
        let (mut uncount_total, mut marked, mut first_heap, mut cur) = (0usize, 0usize, NONE_SLOT, entry.head);
        while cur != NONE_SLOT {
          let idx = cur as usize;
          let prev_free = inner.free_head;
          let Some(record) = inner.slots.get_mut(idx).and_then(|s| s.take_occupied(prev_free)) else { break };
          cur = record.fiber_next;
          inner.batch_mark_heap(record.heap_idx, &mut marked, &mut first_heap);
          inner.cleanup_evicted_maps(shard, idx, &record, true);
          uncount_total += record.state.mark_cancelled_and_finished_batch();
          all_evicted.push((record, None));
        }
        inner.batch_finish_heap(marked, first_heap);
        if uncount_total > 0 {
          shard.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
        }
        if let Some(ef) = inner.release_fiber_entry(fiber_key, entry) {
          emptied_fibers.push(ef);
        }
        let _ = shard.sync_wake_ns(&mut inner, &self.clock);
      } else if !all_evicted.is_empty() {
        let _ = shard.sync_wake_ns(&mut inner, &self.clock);
      }
    }
    let had_evictions = !all_evicted.is_empty();
    if had_evictions {
      self.finalize_evictions(all_evicted);
    }
    if !emptied_fibers.is_empty() {
      self.unregister_fiber_batch(emptied_fibers);
    }
    if had_evictions && !self.is_any_active() {
      self.wake_driver_if_needed();
    }
  }

  fn cancel_group(self: &Arc<Self>, group: &str) -> usize {
    let mut total_cancelled = 0usize;
    let mut all_evicted = Vec::new();
    for shard in &self.shards {
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let mut pending_ids = Vec::new();
      shard.take_pending_evictions(&mut pending_ids);
      let mut inner = lock(&shard.inner);
      if !pending_ids.is_empty() {
        shard.apply_pending_evictions(&mut inner, &mut pending_ids, &mut all_evicted);
      }
      if let Some(entry) = inner.groups.remove(group) {
        shard.group_count.fetch_sub(1, Ordering::Release);
        all_evicted.reserve(entry.len as usize);
        let (mut uncount_total, mut marked, mut first_heap, mut cur) = (0usize, 0usize, NONE_SLOT, entry.head);
        while cur != NONE_SLOT {
          let idx = cur as usize;
          let prev_free = inner.free_head;
          let Some(record) = inner.slots.get_mut(idx).and_then(|s| s.take_occupied(prev_free)) else { break };
          cur = record.group_next;
          inner.batch_mark_heap(record.heap_idx, &mut marked, &mut first_heap);
          inner.cleanup_evicted_maps(shard, idx, &record, false);
          let fiber_emptied = inner.unlink_fiber_slot(idx, &record);
          uncount_total += record.state.mark_cancelled_and_finished_batch();
          all_evicted.push((record, fiber_emptied));
        }
        inner.batch_finish_heap(marked, first_heap);
        if uncount_total > 0 {
          shard.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
          total_cancelled += uncount_total;
        }
        let _ = shard.sync_wake_ns(&mut inner, &self.clock);
      }
    }
    if !all_evicted.is_empty() {
      self.finalize_evictions(all_evicted);
      if !self.is_any_active() {
        self.wake_driver_if_needed();
      }
    }
    total_cancelled
  }

  #[inline]
  fn pause_slot_locked(inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
    let Some(Slot::Occupied(job)) = inner.slots.get_mut(slot) else {
      return (false, false);
    };
    if !job.state.is_active() || job.state.is_paused() || (matches!(job.body, JobBody::After(_)) && job.state.has_flag(FLAG_RUNNING)) {
      return (false, false);
    }
    let prev = job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
    job.state.set_next_run_ms(None);
    job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
    let h_idx = job.heap_idx;
    job.heap_idx = NONE_SLOT;
    let keep_rem = match &job.body {
      JobBody::Cron { state, .. } => state.next_target_ms == NONE_TS,
      JobBody::After(_) | JobBody::Every { .. } => true,
    };
    if prev & FLAG_RUNNING == 0 && keep_rem {
      let deadline = (h_idx != NONE_SLOT).then(|| inner.heap.deadlines[h_idx as usize]);
      job.remaining = deadline.map_or(Duration::ZERO, |d| d.saturating_duration_since(now)).saturating_add(job.remaining);
      job.has_paused_rem = true;
    } else {
      job.remaining = Duration::ZERO;
      job.has_paused_rem = false;
    }
    let was_top = if h_idx != NONE_SLOT { inner.heap_remove_at(h_idx as usize) } else { false };
    (true, was_top)
  }

  #[inline]
  fn now_on_runtime(&self) -> Instant {
    if RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.runtime_id) {
      Instant::now()
    } else {
      let _enter = self.runtime.enter();
      Instant::now()
    }
  }

  fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let now = self.now_on_runtime();
    let shard = self.shard_for_id(job_id);
    let mut inner = lock(&shard.inner);
    let Some((slot, _)) = inner.get_by_id(job_id) else {
      return false;
    };
    let (paused, was_top) = Self::pause_slot_locked(&mut inner, slot, now);
    if paused && was_top {
      let _ = shard.sync_wake_ns(&mut inner, &self.clock);
    }
    paused
  }

  fn pause_group(self: &Arc<Self>, group: &str) -> usize {
    let now = self.now_on_runtime();
    let mut total = 0usize;
    for shard in &self.shards {
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let mut inner = lock(&shard.inner);
      let Some(mut cur) = inner.groups.get(group).map(|g| g.head) else {
        continue;
      };
      let mut any_top = false;
      while cur != NONE_SLOT {
        let slot = cur as usize;
        let next = match inner.slots.get(slot) {
          Some(Slot::Occupied(j)) => j.group_next,
          _ => break,
        };
        let (paused, was_top) = Self::pause_slot_locked(&mut inner, slot, now);
        if paused {
          total += 1;
          any_top |= was_top;
        }
        cur = next;
      }
      if any_top {
        let _ = shard.sync_wake_ns(&mut inner, &self.clock);
      }
    }
    total
  }

  #[inline]
  fn resume_slot_locked(shard: &Shard, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> Option<Option<EvictedJob>> {
    let job = inner.get_slot_mut(slot).filter(|j| j.state.is_active() && j.state.is_paused())?;
    let prev = job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
    if prev & FLAG_RUNNING != 0 {
      return Some(None);
    }
    let saved_rem = job.has_paused_rem.then_some(job.remaining);
    job.has_paused_rem = false;
    job.remaining = Duration::ZERO;
    let next_sched = match &job.body {
      JobBody::After(_) => NextSchedule::Delay { delay: saved_rem.unwrap_or(Duration::ZERO), logical: None },
      JobBody::Every { period, .. } => NextSchedule::Delay { delay: saved_rem.unwrap_or(*period), logical: None },
      JobBody::Cron { .. } => match saved_rem {
        Some(delay) => NextSchedule::Delay { delay, logical: now.checked_add(delay) },
        None => NextSchedule::Cron(now_ms),
      },
    };
    Some(inner.schedule_or_evict(shard, slot, now, now_ms, next_sched))
  }

  fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let now = self.now_on_runtime();
    let now_ms = self.clock.now_ms_at(now);
    let shard = self.shard_for_id(job_id);
    let (evicted, wake_ns, earlier) = {
      let mut inner = lock(&shard.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else {
        return false;
      };
      let Some(ev) = Self::resume_slot_locked(shard, &mut inner, slot, now, now_ms) else {
        return false;
      };
      let (wake_ns, earlier) = shard.sync_wake_ns(&mut inner, &self.clock);
      (ev, wake_ns, earlier)
    };
    if let Some(ev) = evicted {
      self.finalize_eviction_one(ev);
      if !self.is_any_active() {
        self.wake_driver_if_needed();
      }
    } else if wake_ns != WAKE_NONE && (earlier || !self.driver_active.load(Ordering::Acquire)) {
      self.maybe_wake_driver(wake_ns);
    }
    true
  }

  fn resume_group(self: &Arc<Self>, group: &str) -> usize {
    let now = self.now_on_runtime();
    let now_ms = self.clock.now_ms_at(now);
    let mut total = 0usize;
    let mut min_wake = WAKE_NONE;
    let mut all_evicted = Vec::new();
    for shard in &self.shards {
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let mut inner = lock(&shard.inner);
      let Some(mut cur) = inner.groups.get(group).map(|g| g.head) else {
        continue;
      };
      let mut changed = false;
      while cur != NONE_SLOT {
        let slot = cur as usize;
        let next = match inner.slots.get(slot) {
          Some(Slot::Occupied(j)) => j.group_next,
          _ => break,
        };
        if let Some(ev) = Self::resume_slot_locked(shard, &mut inner, slot, now, now_ms) {
          total += 1;
          changed = true;
          all_evicted.extend(ev);
        }
        cur = next;
      }
      if changed {
        let (wake_ns, _) = shard.sync_wake_ns(&mut inner, &self.clock);
        min_wake = min_wake.min(wake_ns);
      }
    }
    if !all_evicted.is_empty() {
      self.finalize_evictions(all_evicted);
      if !self.is_any_active() {
        self.wake_driver_if_needed();
      }
    }
    if min_wake != WAKE_NONE {
      self.maybe_wake_driver(min_wake);
    }
    total
  }

  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn reschedule_slot_locked(
    self: &Arc<Self>, shard: &Shard, inner: &mut ShardInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64, evicted_out: &mut Option<EvictedJob>,
  ) -> Result<bool, ScheduleError> {
    if self.draining.load(Ordering::Acquire) {
      return Err(ScheduleError::Draining);
    }
    let Some(job) = inner.get_slot_mut(slot) else {
      return Err(ScheduleError::UnsupportedReschedule);
    };
    let flags = job.state.flags.load(Ordering::Acquire);
    if flags & (FLAG_CANCELLED | FLAG_FINISHED) != 0 || job.state.signal.is_aborted() || !is_context_live(&job.ctx) {
      return Err(ScheduleError::UnsupportedReschedule);
    }
    let was_wall_clock = is_wall_clock_job(&job.body, job.state.opts());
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
        job.state.kind.store(TimerKind::Every as u8, Ordering::Release);
        (NextSchedule::Delay { delay: period, logical: None }, Some(period))
      }
      (JobBody::Every { .. } | JobBody::Cron { .. }, TimerSchedule::Cron(cron)) => {
        let cron = apply_cron_options(cron, job.state.extra.as_deref())?;
        let cb = job.body.take_repeat_cb();
        job.body = JobBody::Cron { state: Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS }), callback: cb };
        job.state.kind.store(TimerKind::Cron as u8, Ordering::Release);
        (NextSchedule::Cron(now_ms), None)
      }
      _ => return Err(ScheduleError::UnsupportedReschedule),
    };
    let is_wall_clock = is_wall_clock_job(&job.body, job.state.opts());
    if was_wall_clock != is_wall_clock {
      if is_wall_clock {
        inner.wall_clock_jobs += 1;
      } else {
        inner.wall_clock_jobs -= 1;
      }
      shard.wall_clock_jobs.store(inner.wall_clock_jobs, Ordering::Release);
    }
    let Some(job) = inner.get_slot_mut(slot) else {
      return Err(ScheduleError::UnsupportedReschedule);
    };

    job.trigger_queued = false;
    job.logical_deadline = None;
    if flags & (FLAG_PAUSED | FLAG_RUNNING) != 0 {
      job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
      if flags & FLAG_PAUSED != 0
        && let Some(rem) = paused_rem
      {
        job.remaining = rem;
        job.has_paused_rem = true;
      } else {
        job.remaining = Duration::ZERO;
        job.has_paused_rem = false;
      }
      job.state.set_next_run_ms(None);
      return Ok(false);
    }
    job.remaining = Duration::ZERO;
    job.has_paused_rem = false;
    *evicted_out = inner.schedule_or_evict(shard, slot, now, now_ms, next_sched);
    Ok(true)
  }

  fn reschedule_job(self: &Arc<Self>, job_id: u64, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let now = self.now_on_runtime();
    let now_ms = self.clock.now_ms_at(now);
    let shard_idx = shard_idx_of(job_id);
    self.run_shard_drained(shard_idx, |shard, inner| {
      let mut evicted = None;
      let Some((slot, _)) = inner.get_by_id(job_id) else {
        return (Err(ScheduleError::UnsupportedReschedule), None, false);
      };
      match self.reschedule_slot_locked(shard, inner, slot, schedule, now, now_ms, &mut evicted) {
        Ok(scheduled) => (Ok(()), evicted, scheduled),
        Err(err) => (Err(err), evicted, false),
      }
    })
  }

  fn reschedule_by_name(self: &Arc<Self>, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    let now = Instant::now();
    let now_ms = self.clock.now_ms_at(now);
    let shard_idx = name_shard_idx(name);
    self.run_shard_drained(shard_idx, |shard, inner| {
      let mut evicted = None;
      let Some(&slot) = inner.by_name.get(name) else {
        return (Ok(false), None, false);
      };
      if !matches!(inner.slots.get(slot), Some(Slot::Occupied(j)) if j.state.is_active()) {
        return (Ok(false), None, false);
      }
      match self.reschedule_slot_locked(shard, inner, slot, schedule, now, now_ms, &mut evicted) {
        Ok(scheduled) => (Ok(true), evicted, scheduled),
        Err(err) => (Err(err), evicted, false),
      }
    })
  }

  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    if self.draining.load(Ordering::Acquire) {
      return false;
    }
    let shard = self.shard_for_id(job_id);
    let (wake_ns, _) = {
      let mut inner = lock(&shard.inner);
      if self.draining.load(Ordering::Acquire) {
        return false;
      }
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.has_flag(FLAG_RUNNING) && !j.trigger_queued && !j.state.has_reached_max_runs()) else {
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
      shard.sync_wake_ns(&mut inner, &self.clock)
    };
    self.maybe_wake_driver(wake_ns);
    true
  }

  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn apply_repeat_completion_locked(
    &self, shard: &Shard, inner: &mut ShardInner, job_id: u64, dispatch_gen: u32, callback: RepeatCallback, due_deadline: Option<Instant>, cron_target_ms: Option<i64>, disposition: RepeatDisposition,
    now: Instant, now_ms: i64, clear_running: impl FnOnce(),
  ) -> Option<EvictedJob> {
    if let Some((slot, job)) = inner.get_mut_by_id(job_id) {
      if job.state.is_cancelled() || !is_context_live(&job.ctx) {
        let ev = inner.cancel_and_evict_slot(shard, slot).map(|(ev, _)| ev);
        clear_running();
        ev
      } else {
        match &mut job.body {
          JobBody::Every { callback: slot_cb, .. } | JobBody::Cron { callback: slot_cb, .. } => *slot_cb = Some(callback),
          JobBody::After(_) => {}
        }
        let stopping = self.draining.load(Ordering::Acquire) || matches!(disposition, RepeatDisposition::StopFinished) || job.state.has_reached_max_runs() || !job.state.is_within_end_at(now_ms);
        if stopping {
          let _ = job.state.mark_finished_with(Some(&shard.active_count));
          let evicted = inner.evict_slot(shard, slot).map(|(ev, _)| ev);
          clear_running();
          evicted
        } else {
          clear_running();
          if job.state.is_paused() {
            if let RepeatDisposition::Backoff(delay) = disposition {
              if let JobBody::Cron { state, .. } = &mut job.body {
                state.next_target_ms = NONE_TS;
              }
              job.remaining = delay;
              job.has_paused_rem = true;
            } else if let JobBody::Every { period, .. } = job.body {
              job.remaining = period;
              job.has_paused_rem = true;
            }
            job.state.set_next_run_ms(None);
            None
          } else if let RepeatDisposition::Backoff(delay) = disposition {
            if let JobBody::Cron { state, .. } = &mut job.body {
              state.next_target_ms = NONE_TS;
            }
            inner.schedule_or_evict(shard, slot, now, now_ms, NextSchedule::Delay { delay, logical: now.checked_add(delay) })
          } else if let Some(next_sched) = compute_next_repeat_schedule(job, now, now_ms, job.reschedule_gen != dispatch_gen, due_deadline, cron_target_ms) {
            inner.schedule_or_evict(shard, slot, now, now_ms, next_sched)
          } else {
            None
          }
        }
      }
    } else {
      clear_running();
      None
    }
  }

  fn complete_repeat_job(
    self: &Arc<Self>, exit_guard: &mut CallbackExitGuard, dispatch_gen: u32, callback: RepeatCallback, due_deadline: Option<Instant>, cron_target_ms: Option<i64>, disposition: RepeatDisposition,
  ) {
    let job_id = exit_guard.state.id;
    let now = Instant::now();
    let now_ms = self.clock.now_ms_at(now);
    let shard_idx = shard_idx_of(job_id);
    self.run_shard_drained(shard_idx, |shard, inner| {
      let evicted = self.apply_repeat_completion_locked(shard, inner, job_id, dispatch_gen, callback, due_deadline, cron_target_ms, disposition, now, now_ms, || {
        exit_guard.clear_running();
      });
      ((), evicted, true)
    });
  }

  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let counter = &self.shard_for_id(job_id).active_count;
    let _ = state.mark_cancelled_with(Some(counter));
    let evicted = state.mark_finished_with(Some(counter));
    self.clear_running(state);
    if !evicted {
      self.remove_job(job_id, true);
    }
  }

  async fn wait_idle_inner(&self, timeout: Option<Duration>) -> bool {
    if self.running_count.load(Ordering::Acquire) == 0 {
      return true;
    }
    let wait_fut = async {
      loop {
        let mut notified = pin!(self.idle_notify.notified());
        notified.as_mut().enable();
        if self.running_count.load(Ordering::Acquire) == 0 {
          return;
        }
        notified.await;
      }
    };
    match timeout {
      Some(dur) => tokio::time::timeout(dur, wait_fut).await.is_ok(),
      None => {
        wait_fut.await;
        true
      }
    }
  }

  async fn drain_inner(self: &Arc<Self>, timeout: Option<Duration>) -> DrainOutcome {
    self.draining.store(true, Ordering::Release);
    let mut all_evicted = Vec::new();
    for shard in &self.shards {
      let mut pending_ids = Vec::new();
      shard.take_pending_evictions(&mut pending_ids);
      let mut inner = lock(&shard.inner);
      if !pending_ids.is_empty() {
        shard.apply_pending_evictions(&mut inner, &mut pending_ids, &mut all_evicted);
      }
      inner.immediate_triggers.clear();
      let mut cur = inner.active_head;
      while cur != NONE_SLOT {
        let slot = cur as usize;
        let (next, is_running) = match inner.slots.get(slot) {
          Some(Slot::Occupied(j)) => (j.active_next, j.state.has_flag(FLAG_RUNNING)),
          _ => break,
        };
        if !is_running {
          if let Some((ev, _)) = inner.cancel_and_evict_slot(shard, slot) {
            all_evicted.push(ev);
          }
        } else {
          let _ = inner.heap_remove_slot(slot);
        }
        cur = next;
      }
      let _ = shard.sync_wake_ns(&mut inner, &self.clock);
    }
    if !all_evicted.is_empty() {
      self.finalize_evictions(all_evicted);
    }
    if !self.driver_active.load(Ordering::Acquire) && !self.is_any_active() {
      self.prune_if_idle();
    } else if self.driver_active.load(Ordering::Acquire) {
      self.wake_driver_if_needed();
    }
    if self.wait_idle_inner(timeout).await {
      DrainOutcome::Idle
    } else {
      let remaining = self.running_count.load(Ordering::Acquire);
      if remaining == 0 { DrainOutcome::Idle } else { DrainOutcome::TimedOut { remaining } }
    }
  }

  fn evict_completed_oneshots_batch(self: &Arc<Self>, job_ids: Vec<u64>) {
    let mut by_shard: [Vec<u64>; NUM_SHARDS] = std::array::from_fn(|_| Vec::new());
    for id in job_ids {
      by_shard[shard_idx_of(id)].push(id);
    }
    let mut evicted_batch = Vec::new();
    for (shard_idx, ids) in by_shard.into_iter().enumerate() {
      if ids.is_empty() {
        continue;
      }
      let shard = &self.shards[shard_idx];
      let mut inner = lock(&shard.inner);
      for id in ids {
        if let Some((slot, _)) = inner.get_by_id(id)
          && let Some((ev, _)) = inner.evict_slot(shard, slot)
        {
          evicted_batch.push(ev);
        }
      }
      let _ = shard.sync_wake_ns(&mut inner, &self.clock);
    }
    if !evicted_batch.is_empty() {
      self.finalize_evictions(evicted_batch);
    }
    if !self.is_any_active() {
      self.wake_driver_if_needed();
    }
  }

  fn try_remove_if_all_empty(self: &Arc<Self>, map: &mut FastMap<RuntimeId, Arc<Self>>, drv: &mut DriverState) -> bool {
    if drv.active_driver.is_some() || drv.removed {
      return false;
    }
    // Acquire all shard locks in ascending order to verify emptiness atomically.
    let mut guards = Vec::with_capacity(NUM_SHARDS);
    for shard in &self.shards {
      let g = lock(&shard.inner);
      if !g.is_empty() || shard.has_pending_evictions() {
        return false;
      }
      guards.push(g);
    }
    for g in &mut guards {
      g.heap.clear();
      g.immediate_triggers.clear();
      g.by_name.clear();
      g.groups.clear();
      g.last_fiber = None;
    }
    if map.get(&self.runtime_id).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.runtime_id);
      drv.removed = true;
      self.removed.store(true, Ordering::Release);
    }
    drop(guards);
    true
  }

  fn prune_if_idle(self: &Arc<Self>) {
    if self.is_any_active() || self.driver_active.load(Ordering::Acquire) {
      return;
    }
    let mut map = lock(&SCHEDULERS);
    let mut drv = lock(&self.driver);
    let _ = self.try_remove_if_all_empty(&mut map, &mut drv);
  }
}

struct DriverDropGuard {
  sched: Arc<Scheduler>,
  driver_gen: u64,
  disarmed: bool,
}
impl DriverDropGuard {
  fn release_locked(sched: &Arc<Scheduler>, driver_gen: u64, map: &mut FastMap<RuntimeId, Arc<Scheduler>>, drv: &mut DriverState) {
    if drv.active_driver == Some(driver_gen) {
      drv.active_driver = None;
      sched.driver_active.store(false, Ordering::Release);
      sched.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::SeqCst);
      let _ = sched.try_remove_if_all_empty(map, drv);
    }
  }
}
impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    if self.disarmed {
      return;
    }
    let mut map = lock(&SCHEDULERS);
    let mut drv = lock(&self.sched.driver);
    Self::release_locked(&self.sched, self.driver_gen, &mut map, &mut drv);
    self.disarmed = true;
  }
}

fn compute_next_repeat_schedule(job: &mut JobRecord, now: Instant, now_ms: i64, was_rescheduled: bool, due_deadline: Option<Instant>, cron_target_ms: Option<i64>) -> Option<NextSchedule> {
  let misfire = job.state.opts().and_then(|o| o.misfire);
  match &mut job.body {
    JobBody::Every { period, .. } => {
      let period = *period;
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
              let wait_ns = period_ns - (now.saturating_duration_since(due).as_nanos() % period_ns);
              let wait = Duration::new((wait_ns / 1_000_000_000) as u64, (wait_ns % 1_000_000_000) as u32);
              (wait, now.checked_add(wait))
            }
            MisfirePolicy::Burst => (Duration::ZERO, next_opt.or(Some(now))),
            MisfirePolicy::FireOnceNow => (Duration::ZERO, Some(now)),
          },
        }
      };
      Some(NextSchedule::Delay { delay, logical })
    }
    JobBody::Cron { state, .. } => {
      let policy = misfire.unwrap_or(MisfirePolicy::Skip);
      if !was_rescheduled
        && policy == MisfirePolicy::FireOnceNow
        && let Some(target) = cron_target_ms
      {
        return Some(match state.schedule.next_utc_millis_after(target).filter(|&ts| job.state.is_within_end_at(ts)) {
          None => NextSchedule::Evict,
          Some(next) if next <= now_ms => {
            state.next_target_ms = now_ms;
            NextSchedule::Delay { delay: Duration::ZERO, logical: Some(now) }
          }
          Some(_) => NextSchedule::Cron(target),
        });
      }
      let cursor = if was_rescheduled {
        now_ms
      } else if policy == MisfirePolicy::Burst {
        cron_target_ms.unwrap_or(now_ms)
      } else {
        cron_target_ms.map_or(now_ms, |t| t.max(now_ms))
      };
      Some(NextSchedule::Cron(cursor))
    }
    JobBody::After(_) => None,
  }
}

#[allow(clippy::too_many_arguments)]
fn prepare_dispatch_slot(
  shard: &Shard, inner: &mut ShardInner, sched: &Scheduler, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool, due_deadline: Option<Instant>,
) -> (Option<Dispatch>, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else {
    return (None, None);
  };
  if is_manual_trigger && (job.state.is_cancelled() || !is_context_live(&job.ctx)) {
    return (None, inner.cancel_and_evict_slot(shard, slot).map(|(ev, _)| ev));
  }
  if job.state.has_flag(FLAG_RUNNING) {
    return (None, None);
  }

  if job.state.has_reached_max_runs() {
    let _ = job.state.mark_finished_with(Some(&shard.active_count));
    return (None, inner.evict_slot(shard, slot).map(|(ev, _)| ev));
  }

  // Handle multi-chunk sleep (> MAX_SLEEP_CHUNK) for non-triggered deadlines.
  if !is_manual_trigger && !job.has_paused_rem && !job.remaining.is_zero() {
    let rem = job.remaining;
    inner.schedule_chunk(slot, now, rem);
    return (None, None);
  }

  // Guard against coarse wakeups before start_at_ms or past end_at_ms.
  if !is_manual_trigger {
    if let Some(start) = job.state.opts().and_then(|o| o.start_at_ms)
      && now_ms < start
    {
      inner.schedule_chunk(slot, now, Duration::from_millis((start - now_ms) as u64));
      return (None, None);
    }
    if !job.state.is_within_end_at(now_ms) {
      let _ = job.state.mark_finished_with(Some(&shard.active_count));
      return (None, inner.evict_slot(shard, slot).map(|(ev, _)| ev));
    }
  }

  // For cron jobs, verify virtual/wall clock reached target (guards against coarse sleep wakeups).
  if !is_manual_trigger
    && let JobBody::Cron { state, .. } = &job.body
    && state.next_target_ms != NONE_TS
  {
    let rem_ms = state.next_target_ms.saturating_sub(now_ms);
    if rem_ms > 0 {
      inner.schedule_chunk(slot, now, Duration::from_millis(rem_ms as u64));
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

  sched.mark_running(&job.state);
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

async fn run_guarded_fut_pending(st: &JobState, task_ctx: &Context, mut fut: TaskFuture) -> RunOutcome {
  let mut notified = pin!(st.notify.notified());
  notified.as_mut().enable();
  if st.is_cancelled() || !is_context_live(task_ctx) {
    return RunOutcome::Cancelled;
  }
  let mut aborted = pin!(st.signal.aborted());
  let timeout_dur = st.opts().and_then(|o| o.run_timeout);
  let mut timeout = pin!(async {
    match timeout_dur {
      Some(d) => tokio::time::sleep(d).await,
      None => std::future::pending::<()>().await,
    }
  });
  std::future::poll_fn(|cx| {
    if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() {
      return Poll::Ready(RunOutcome::Cancelled);
    }
    if let Some(d) = timeout_dur
      && timeout.as_mut().poll(cx).is_ready()
    {
      return Poll::Ready(RunOutcome::TimedOut(d));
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

#[inline]
fn evaluate_repeat_outcome(sched: &Scheduler, task_ctx: &Context, state: &JobState, label: &str, started_at: Instant, outcome: RunOutcome) -> Option<RepeatDisposition> {
  match outcome {
    RunOutcome::Completed => {
      state.record_success(started_at.elapsed());
      (!state.is_cancelled()).then_some(RepeatDisposition::Continue)
    }
    RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
      let streak = report_and_record_failure(sched, task_ctx, state, label, started_at, outcome);
      let opts = state.opts();
      if state.is_cancelled() {
        None
      } else if opts.and_then(|o| o.max_consecutive_failures).is_some_and(|max| streak >= max) {
        Some(RepeatDisposition::StopFinished)
      } else {
        match opts.and_then(|o| o.failure_policy).unwrap_or(FailurePolicy::Continue) {
          FailurePolicy::Continue => Some(RepeatDisposition::Continue),
          FailurePolicy::StopOnError => Some(RepeatDisposition::StopFinished),
          FailurePolicy::Backoff { initial_delay, max_delay, multiplier } => Some(RepeatDisposition::Backoff(compute_backoff_delay(initial_delay, max_delay, multiplier, streak))),
        }
      }
    }
    RunOutcome::Cancelled => None,
  }
}

enum InlineCompletion {
  OneshotEvict(u64),
  RepeatComplete { job_id: u64, state: Arc<JobState>, dispatch_gen: u32, callback: RepeatCallback, due_deadline: Option<Instant>, cron_target_ms: Option<i64>, disposition: RepeatDisposition },
  RepeatCancel { job_id: u64, state: Arc<JobState> },
}

fn dispatch_after_inline_or_spawn(sched: &Arc<Scheduler>, job_id: u64, state: Arc<JobState>, ctx: Context, mut fut: TaskFuture, completed_ids: &mut Vec<u64>) {
  let started_at = Instant::now();
  let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
  let first_outcome = if state.is_cancelled() || !is_context_live(&ctx) {
    Some(RunOutcome::Cancelled)
  } else {
    match std::panic::catch_unwind(AssertUnwindSafe(|| fut.poll_outcome(&mut noop_cx))) {
      Ok(Poll::Ready(out)) => Some(out),
      Err(payload) => Some(RunOutcome::Panicked(payload)),
      Ok(Poll::Pending) => (state.is_cancelled() || !is_context_live(&ctx)).then_some(RunOutcome::Cancelled),
    }
  };
  if let Some(outcome) = first_outcome {
    let completed_normally = match outcome {
      RunOutcome::Completed => {
        state.record_success(started_at.elapsed());
        !state.is_cancelled()
      }
      RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
        let _ = report_and_record_failure(sched, &ctx, &state, "timer after", started_at, outcome);
        false
      }
      RunOutcome::Cancelled => false,
    };
    let evicted = state.finish_oneshot(completed_normally, sched);
    drop(fut);
    if !evicted {
      completed_ids.push(job_id);
    }
    return;
  }
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));
  let tracked = ctx.fiber().task(async move {
    let mut exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, completed_normally: false, is_oneshot: true, running_cleared: false };
    let outcome = run_guarded_fut_pending(&exit_guard.state, &task_ctx, fut).await;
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
  });
  match tracked {
    Ok(tracked) => {
      sched.runtime.spawn(tracked);
    }
    Err(_) => sched.cancel_running_job(&state, job_id),
  }
}

fn dispatch_inline_or_spawn(sched: &Arc<Scheduler>, dispatch: Dispatch, completions: &mut Vec<InlineCompletion>) {
  let Dispatch { job_id, state, ctx, dispatch_gen, due_deadline, action } = dispatch;
  match action {
    DispatchAction::After(fut) => {
      let mut completed_ids = Vec::new();
      dispatch_after_inline_or_spawn(sched, job_id, state, ctx, fut, &mut completed_ids);
      for id in completed_ids {
        completions.push(InlineCompletion::OneshotEvict(id));
      }
    }
    DispatchAction::Repeat { label, mut callback, cron_target_ms } => {
      let started_at = Instant::now();
      let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
      enum FirstStep {
        Done(RunOutcome),
        Pending(TaskFuture),
      }
      let first = if state.is_cancelled() || !is_context_live(&ctx) {
        FirstStep::Done(RunOutcome::Cancelled)
      } else {
        let fut_res = match &mut callback {
          RepeatCallback::Infallible(cb) => std::panic::catch_unwind(AssertUnwindSafe(cb)).map(TaskFuture::Infallible),
          RepeatCallback::Fallible(cb) => std::panic::catch_unwind(AssertUnwindSafe(cb)).map(TaskFuture::Fallible),
        };
        match fut_res {
          Err(payload) => FirstStep::Done(RunOutcome::Panicked(payload)),
          Ok(mut fut) => match std::panic::catch_unwind(AssertUnwindSafe(|| fut.poll_outcome(&mut noop_cx))) {
            Ok(Poll::Ready(out)) => FirstStep::Done(out),
            Err(payload) => FirstStep::Done(RunOutcome::Panicked(payload)),
            Ok(Poll::Pending) => {
              if state.is_cancelled() || !is_context_live(&ctx) {
                FirstStep::Done(RunOutcome::Cancelled)
              } else {
                FirstStep::Pending(fut)
              }
            }
          },
        }
      };

      match first {
        FirstStep::Done(outcome) => {
          if let Some(disposition) = evaluate_repeat_outcome(sched, &ctx, &state, label, started_at, outcome) {
            completions.push(InlineCompletion::RepeatComplete { job_id, state, dispatch_gen, callback, due_deadline, cron_target_ms, disposition });
          } else {
            completions.push(InlineCompletion::RepeatCancel { job_id, state });
          }
        }
        FirstStep::Pending(fut) => {
          let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));
          let tracked = ctx.fiber().task(async move {
            let mut exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, completed_normally: false, is_oneshot: false, running_cleared: false };
            let outcome = run_guarded_fut_pending(&exit_guard.state, &task_ctx, fut).await;
            let disposition = evaluate_repeat_outcome(&exit_guard.sched, &task_ctx, &exit_guard.state, label, started_at, outcome);
            exit_guard.completed_normally = disposition.is_some();
            let sched = Arc::clone(&exit_guard.sched);
            if let Some(disposition) = disposition {
              sched.complete_repeat_job(&mut exit_guard, dispatch_gen, callback, due_deadline, cron_target_ms, disposition);
            } else {
              exit_guard.running_cleared = true;
              sched.cancel_running_job(&exit_guard.state, job_id);
            }
          });
          match tracked {
            Ok(tracked) => {
              sched.runtime.spawn(tracked);
            }
            Err(_) => sched.cancel_running_job(&state, job_id),
          }
        }
      }
    }
  }
}

fn flush_inline_completions(sched: &Arc<Scheduler>, completions: &mut Vec<InlineCompletion>, evicted_batch: &mut Vec<EvictedJob>) {
  if completions.is_empty() {
    return;
  }
  let now = Instant::now();
  let now_ms = sched.clock.now_ms_at(now);

  // Fast path: if all completions belong to the same shard (common case on single-threaded / low-concurrency bursts), lock once.
  let mut by_shard: [Vec<InlineCompletion>; NUM_SHARDS] = std::array::from_fn(|_| Vec::new());
  for item in completions.drain(..) {
    let idx = match &item {
      InlineCompletion::OneshotEvict(id) | InlineCompletion::RepeatComplete { job_id: id, .. } | InlineCompletion::RepeatCancel { job_id: id, .. } => shard_idx_of(*id),
    };
    by_shard[idx].push(item);
  }

  for (shard_idx, mut items) in by_shard.into_iter().enumerate() {
    if items.is_empty() {
      continue;
    }
    let shard = &sched.shards[shard_idx];
    let mut inner = lock(&shard.inner);
    for item in items.drain(..) {
      match item {
        InlineCompletion::OneshotEvict(job_id) => {
          if let Some((slot, _)) = inner.get_by_id(job_id)
            && let Some((ev, _)) = inner.evict_slot(shard, slot)
          {
            evicted_batch.push(ev);
          }
        }
        InlineCompletion::RepeatComplete { job_id, state, dispatch_gen, callback, due_deadline, cron_target_ms, disposition } => {
          let ev = sched.apply_repeat_completion_locked(shard, &mut inner, job_id, dispatch_gen, callback, due_deadline, cron_target_ms, disposition, now, now_ms, || {
            sched.clear_running(&state);
          });
          evicted_batch.extend(ev);
        }
        InlineCompletion::RepeatCancel { job_id, state } => {
          let _ = state.mark_cancelled_with(Some(&shard.active_count));
          let _ = state.mark_finished_with(Some(&shard.active_count));
          sched.clear_running(&state);
          if let Some((slot, _)) = inner.get_by_id(job_id)
            && let Some((ev, _)) = inner.evict_slot(shard, slot)
          {
            evicted_batch.push(ev);
          }
        }
      }
    }
    let _ = shard.sync_wake_ns(&mut inner, &sched.clock);
  }
}

async fn driver_loop(mut guard: DriverDropGuard) {
  let sched = Arc::clone(&guard.sched);
  let is_multithread = sched.runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread;
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let mut dispatches = Vec::new();
  let mut completions = Vec::new();
  let mut evicted_batch = Vec::new();
  let mut pending_ids = Vec::new();

  loop {
    let mut notified = pin!(sched.notify.notified());
    notified.as_mut().enable();
    sched.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::SeqCst);
    sched.driver_wake.notified.store(false, Ordering::SeqCst);

    let now = Instant::now();
    let now_ns = sched.clock.instant_to_ns(now);
    let (now_ms, drift_ms) = sched.clock.resync_now_ms_at(now);
    let draining = sched.draining.load(Ordering::Acquire);
    let mut min_deadline: Option<Instant> = None;
    let mut has_wall_clock = false;

    for shard in &sched.shards {
      let wc_count = shard.wall_clock_jobs.load(Ordering::Acquire);
      if wc_count > 0 {
        has_wall_clock = true;
      }
      let needs_drift_realign = wc_count > 0 && shard.applied_drift_ms.load(Ordering::Acquire) != drift_ms;
      let has_evicts = shard.has_pending_evictions();
      let wake_ns = shard.next_wake_ns.load(Ordering::Acquire);

      if !has_evicts && !needs_drift_realign && (draining || wake_ns > now_ns) {
        if !draining && wake_ns != WAKE_NONE {
          let dl = sched.clock.tokio_start + Duration::from_nanos(wake_ns.saturating_sub(WAKE_NS_OFFSET));
          min_deadline = Some(min_deadline.map_or(dl, |cur| cur.min(dl)));
        }
        continue;
      }

      if has_evicts {
        shard.take_pending_evictions(&mut pending_ids);
      }
      let shard_next = {
        let mut inner = lock(&shard.inner);
        if !pending_ids.is_empty() {
          shard.apply_pending_evictions(&mut inner, &mut pending_ids, &mut evicted_batch);
        }
        if needs_drift_realign {
          shard.applied_drift_ms.store(drift_ms, Ordering::Release);
          inner.realign_wall_clock_jobs(now, now_ms);
        }

        let next = if draining {
          inner.immediate_triggers.clear();
          None
        } else {
          while let Some(job_id) = inner.immediate_triggers.pop_front() {
            if let Some((slot, job)) = inner.get_mut_by_id(job_id)
              && job.trigger_queued
            {
              job.trigger_queued = false;
              let (d, ev) = prepare_dispatch_slot(shard, &mut inner, &sched, slot, now, now_ms, true, None);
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
                evicted_batch.extend(inner.cancel_and_evict_slot(shard, slot).map(|(ev, _)| ev));
              } else if flags & FLAG_PAUSED != 0 {
                let _ = inner.heap_pop();
              } else if top_deadline > now {
                next = Some(top_deadline);
                break;
              } else {
                let _ = inner.heap_pop();
                if flags & FLAG_RUNNING == 0 {
                  let (d, ev) = prepare_dispatch_slot(shard, &mut inner, &sched, slot, now, now_ms, false, Some(top_deadline));
                  evicted_batch.extend(ev);
                  dispatches.extend(d);
                }
              }
            } else {
              let _ = inner.heap_pop();
            }
          }
          next
        };
        let _ = shard.sync_wake_ns(&mut inner, &sched.clock);
        if inner.wall_clock_jobs > 0 {
          has_wall_clock = true;
        }
        next
      };
      if let Some(dl) = shard_next {
        min_deadline = Some(min_deadline.map_or(dl, |cur| cur.min(dl)));
      }
    }

    if !evicted_batch.is_empty() {
      sched.finalize_evictions(evicted_batch.drain(..));
    }

    let did_dispatch = !dispatches.is_empty();
    if did_dispatch {
      if is_multithread {
        let mut after_batch = Vec::new();
        for dispatch in dispatches.drain(..) {
          if matches!(dispatch.action, DispatchAction::After(_)) {
            after_batch.push(dispatch);
          } else {
            dispatch_inline_or_spawn(&sched, dispatch, &mut completions);
          }
        }
        if !after_batch.is_empty() {
          let batch_sched = Arc::clone(&sched);
          sched.runtime.spawn(async move {
            let mut completed_ids = Vec::with_capacity(after_batch.len());
            for dispatch in after_batch {
              if let DispatchAction::After(fut) = dispatch.action {
                dispatch_after_inline_or_spawn(&batch_sched, dispatch.job_id, dispatch.state, dispatch.ctx, fut, &mut completed_ids);
              }
            }
            if !completed_ids.is_empty() {
              batch_sched.evict_completed_oneshots_batch(completed_ids);
            }
          });
        }
      } else {
        for dispatch in dispatches.drain(..) {
          dispatch_inline_or_spawn(&sched, dispatch, &mut completions);
        }
      }
      flush_inline_completions(&sched, &mut completions, &mut evicted_batch);
      if !evicted_batch.is_empty() {
        sched.finalize_evictions(evicted_batch.drain(..));
      }
      // Inline completions may have scheduled earlier deadlines (e.g. Repeat jobs); re-scan shards.
      min_deadline = None;
      let post_now = Instant::now();
      let post_now_ns = sched.clock.instant_to_ns(post_now);
      let mut any_immediate = false;
      for shard in &sched.shards {
        let wake_ns = shard.next_wake_ns.load(Ordering::Acquire);
        if wake_ns <= post_now_ns {
          any_immediate = true;
          break;
        }
        if wake_ns != WAKE_NONE {
          let dl = sched.clock.tokio_start + Duration::from_nanos(wake_ns.saturating_sub(WAKE_NS_OFFSET));
          min_deadline = Some(min_deadline.map_or(dl, |cur| cur.min(dl)));
        }
      }
      if any_immediate {
        // Yield cooperatively so other tasks (cancel/drain) can make progress during Burst storms.
        tokio::task::yield_now().await;
        continue;
      }
    }

    match min_deadline {
      Some(deadline) => {
        let wake_at = if has_wall_clock { now.checked_add(WALL_CLOCK_MAX_SLEEP_CHUNK).map_or(deadline, |cap| deadline.min(cap)) } else { deadline };
        let wake_ns = sched.clock.instant_to_ns(wake_at);
        sched.driver_wake.sleep_ns.store(wake_ns, Ordering::SeqCst);
        // Dekker re-scan: check if any shard gained an earlier deadline or pending evictions before we sleep.
        let mut need_reloop = sched.driver_wake.notified.load(Ordering::SeqCst);
        if !need_reloop {
          for shard in &sched.shards {
            if shard.next_wake_ns.load(Ordering::SeqCst) < wake_ns || shard.has_pending_evictions() {
              need_reloop = true;
              break;
            }
          }
        }
        if need_reloop {
          sched.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::SeqCst);
          continue;
        }
        sleep.as_mut().reset(wake_at);
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
      }
      None => {
        sched.driver_wake.sleep_ns.store(WAKE_NONE, Ordering::SeqCst);
        let mut need_reloop = sched.driver_wake.notified.load(Ordering::SeqCst);
        if !need_reloop {
          for shard in &sched.shards {
            if shard.next_wake_ns.load(Ordering::SeqCst) < WAKE_NONE || shard.has_pending_evictions() {
              need_reloop = true;
              break;
            }
          }
        }
        if need_reloop {
          sched.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::SeqCst);
          continue;
        }
        if !sched.is_any_active() {
          let mut map = lock(&SCHEDULERS);
          let mut drv = lock(&sched.driver);
          if drv.active_driver == Some(guard.driver_gen) {
            drv.active_driver = None;
            if sched.try_remove_if_all_empty(&mut map, &mut drv) {
              sched.driver_active.store(false, Ordering::Release);
              sched.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::SeqCst);
              guard.disarmed = true;
              return;
            }
            // A shard became non-empty concurrently; restore driver ownership and re-loop.
            drv.active_driver = Some(guard.driver_gen);
            sched.driver_wake.sleep_ns.store(WAKE_AWAKE, Ordering::SeqCst);
            continue;
          }
        }
        notified.await;
      }
    }
  }
}

#[inline]
fn active_handle(j: &JobRecord) -> Option<TimerHandle> {
  j.state.is_active().then(|| TimerHandle(Some(Arc::clone(&j.state))))
}

#[inline]
fn append_active_list(slots: &[Slot], mut cur: u32, out: &mut Vec<TimerHandle>, next_of: impl Fn(&JobRecord) -> u32) {
  while cur != NONE_SLOT {
    let Some(Slot::Occupied(j)) = slots.get(cur as usize) else {
      break;
    };
    if let Some(h) = active_handle(j) {
      out.push(h);
    }
    cur = next_of(j);
  }
}

#[inline]
fn finalize_job_list(mut out: Vec<TimerHandle>, shards_matched: usize) -> Vec<TimerHandle> {
  out.reverse();
  if shards_matched > 1 && !out.is_sorted_by_key(TimerHandle::id) {
    out.sort_unstable_by_key(TimerHandle::id);
  }
  out
}

#[cfg(feature = "cron-tz")]
fn apply_cron_options(mut cron: CronSchedule, extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  if let Some(ex) = extra {
    if let Some(tz) = ex.opts.timezone {
      cron = cron.with_timezone(tz).map_err(|_| ScheduleError::InvalidTimezone)?;
    }
    if let Some(policy) = ex.opts.dst_policy {
      cron = cron.with_dst_policy(policy);
    }
  }
  Ok(cron)
}

#[cfg(not(feature = "cron-tz"))]
#[inline]
fn apply_cron_options(cron: CronSchedule, _extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  Ok(cron)
}

fn schedule_configured<F>(
  ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F, make_after: impl FnOnce(F) -> TaskFuture, make_repeat: impl FnOnce(F) -> RepeatCallback,
) -> Result<TimerHandle, ScheduleError> {
  let extra = validate_options(options)?;
  match schedule {
    TimerSchedule::After(delay) => schedule_job(ctx, JobBody::After(Some(make_after(task))), Some(delay), false, extra),
    TimerSchedule::Every(period) => {
      let period = period.max(MIN_INTERVAL);
      schedule_job(ctx, JobBody::Every { period, callback: Some(make_repeat(task)) }, Some(period), false, extra)
    }
    TimerSchedule::Cron(cron) => {
      let cron = apply_cron_options(cron, extra.as_deref())?;
      schedule_job(ctx, JobBody::Cron { state: Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS }), callback: Some(make_repeat(task)) }, None, true, extra)
    }
  }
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
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    schedule_configured(ctx, schedule, options, task, |mut f| TaskFuture::Infallible(Box::pin(async move { f().await })), |mut f| RepeatCallback::Infallible(Box::new(move || Box::pin(f()))))
  }

  /// Schedules a fallible timer job returning `Result<(), E>` with explicit [`TimerSchedule`] and [`JobOptions`].
  pub fn try_schedule_in<F, Fut, E>(&self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F) -> Result<TimerHandle, ScheduleError>
  where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: Into<CoreError>,
  {
    schedule_configured(
      ctx,
      schedule,
      options,
      task,
      |mut f| TaskFuture::Fallible(Box::pin(async move { f().await.map_err(Into::into) })),
      |mut f| {
        RepeatCallback::Fallible(Box::new(move || {
          let fut = f();
          Box::pin(async move { fut.await.map_err(Into::into) })
        }))
      },
    )
  }

  /// Looks up an active timer job by its [`TimerHandle::id`] on the current Tokio runtime.
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    (id != 0).then(current_scheduler).flatten().and_then(|s| lock(&s.shard_for_id(id).inner).get_by_id(id).and_then(|(_, j)| active_handle(j)))
  }

  /// Looks up an active timer job by its unique name on the current Tokio runtime in O(1) time.
  pub fn job_by_name(&self, name: &str) -> Option<TimerHandle> {
    let s = current_scheduler()?;
    let inner = lock(&s.shards[name_shard_idx(name)].inner);
    let &slot = inner.by_name.get(name)?;
    match inner.slots.get(slot)? {
      Slot::Occupied(j) => active_handle(j),
      Slot::Vacant { .. } => None,
    }
  }

  /// Returns `true` if an active timer job with the given name exists on the current Tokio runtime.
  pub fn has_job(&self, name: &str) -> bool {
    let Some(s) = current_scheduler() else { return false };
    let inner = lock(&s.shards[name_shard_idx(name)].inner);
    inner.by_name.get(name).and_then(|&slot| inner.slots.get(slot)).is_some_and(|s| matches!(s, Slot::Occupied(j) if j.state.is_active()))
  }

  /// Cancels the active timer job registered under `name`, returning `true` if a job was found and cancelled.
  pub fn cancel_by_name(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.cancel_by_name(name))
  }

  /// Reschedules the active timer job registered under `name` in place, returning `Ok(false)` if no active job has that name.
  pub fn reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    match current_scheduler() {
      Some(s) => s.reschedule_by_name(name, schedule),
      None => Ok(false),
    }
  }

  /// Lists all active timer jobs on the current Tokio runtime, sorted by job ID.
  pub fn jobs(&self) -> Vec<TimerHandle> {
    let Some(s) = current_scheduler() else { return Vec::new() };
    let mut out = Vec::with_capacity(s.total_active_count());
    let mut all_evicted = Vec::new();
    let mut shards_matched = 0usize;
    for shard in &s.shards {
      if shard.active_count.load(Ordering::Acquire) == 0 && !shard.has_pending_evictions() {
        continue;
      }
      let mut pending_ids = Vec::new();
      shard.take_pending_evictions(&mut pending_ids);
      let mut inner = lock(&shard.inner);
      if !pending_ids.is_empty() {
        shard.apply_pending_evictions(&mut inner, &mut pending_ids, &mut all_evicted);
      }
      let before = out.len();
      append_active_list(&inner.slots, inner.active_head, &mut out, |j| j.active_next);
      if out.len() > before {
        shards_matched += 1;
      }
    }
    if !all_evicted.is_empty() {
      s.finalize_evictions(all_evicted);
    }
    finalize_job_list(out, shards_matched)
  }

  /// Lists all active timer jobs scoped to `ctx`'s fiber on the current Tokio runtime, sorted by job ID.
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    let fiber = ctx.fiber();
    if fiber.signal().is_aborted() {
      return Vec::new();
    }
    let Some(sched) = current_scheduler() else { return Vec::new() };
    let fk = fiber_key_of(fiber, ctx);
    let mut out = Vec::new();
    let mut shards_matched = 0usize;
    for shard in &sched.shards {
      if shard.active_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let inner = lock(&shard.inner);
      if let Some(entry) = inner.fibers.get(&fk) {
        out.reserve(entry.len as usize);
        let before = out.len();
        let mut cur = entry.head;
        while cur != NONE_SLOT {
          let Some(Slot::Occupied(j)) = inner.slots.get(cur as usize) else {
            break;
          };
          if !j.state.has_flag(FLAG_CANCELLED | FLAG_FINISHED) {
            out.push(TimerHandle(Some(Arc::clone(&j.state))));
          }
          cur = j.fiber_next;
        }
        if out.len() > before {
          shards_matched += 1;
        }
      }
    }
    finalize_job_list(out, shards_matched)
  }

  /// Lists all active timer jobs belonging to `group` on the current Tokio runtime in O(k) time, sorted by job ID.
  pub fn jobs_in_group(&self, group: &str) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else { return Vec::new() };
    let mut out = Vec::new();
    let mut shards_matched = 0usize;
    for shard in &sched.shards {
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let inner = lock(&shard.inner);
      if let Some(entry) = inner.groups.get(group) {
        out.reserve(entry.len as usize);
        let before = out.len();
        append_active_list(&inner.slots, entry.head, &mut out, |j| j.group_next);
        if out.len() > before {
          shards_matched += 1;
        }
      }
    }
    finalize_job_list(out, shards_matched)
  }

  /// Pauses all active, unpaused timer jobs belonging to `group` in O(k) time, returning the number of jobs paused.
  pub fn pause_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.pause_group(group))
  }

  /// Resumes all active, paused timer jobs belonging to `group` in O(k) time, returning the number of jobs resumed.
  pub fn resume_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.resume_group(group))
  }

  /// Cancels all active timer jobs belonging to `group` in O(k) time, returning the number of jobs cancelled.
  pub fn cancel_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.cancel_group(group))
  }

  /// Awaits completion of all currently in-flight timer callbacks without halting future dispatches.
  /// Returns `true` if the scheduler reached zero running callbacks before `timeout` elapsed, or `false` on timeout.
  pub async fn wait_idle(&self, timeout: Option<Duration>) -> bool {
    let Some(sched) = current_scheduler() else { return true };
    sched.wait_idle_inner(timeout).await
  }

  /// Begins graceful shutdown on the current runtime's scheduler: rejects new schedules, cancels queued/pending triggers,
  /// and awaits all currently executing callbacks up to `timeout`.
  pub async fn drain(&self, timeout: Option<Duration>) -> DrainOutcome {
    let Some(sched) = current_scheduler() else { return DrainOutcome::Idle };
    sched.drain_inner(timeout).await
  }

  /// Returns the number of currently active timer jobs on the current Tokio runtime.
  pub fn active_count(&self) -> usize {
    current_scheduler().map_or(0, |s| s.total_active_count())
  }

  #[doc(hidden)]
  pub fn __test_shift_wall_clock_ms(&self, delta_ms: i64) {
    if let Some(sched) = current_scheduler() {
      sched.clock.test_wall_offset_ms.fetch_add(delta_ms, Ordering::AcqRel);
    }
  }

  #[doc(hidden)]
  pub fn __test_group_map_len(&self) -> usize {
    let Some(s) = current_scheduler() else { return 0 };
    let mut names = FastMap::<Arc<str>, ()>::default();
    for shard in &s.shards {
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      for k in lock(&shard.inner).groups.keys() {
        names.insert(Arc::clone(k), ());
      }
    }
    names.len()
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
