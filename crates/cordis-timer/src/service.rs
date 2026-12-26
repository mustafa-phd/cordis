use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::Duration;

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, FastMap, FastSet, FiberState, Service};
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
const NONE_DEADLINE_NS: u64 = u64::MAX;
const SLOT_BITS: u32 = 24;
const SLOT_MASK: u64 = (1u64 << SLOT_BITS) - 1;
const SHARD_BITS: u32 = 5;
const SHARD_COUNT: usize = 1 << SHARD_BITS;
const SHARD_MASK: usize = SHARD_COUNT - 1;
const SHARD_MASK_U64: u64 = SHARD_MASK as u64;
const SEQ_SHIFT: u32 = SLOT_BITS + SHARD_BITS;
const NONE_SLOT: u32 = u32::MAX;
const PENDING_EVICT_WAKE_THRESHOLD: usize = 256;

static NEXT_SHARD_IDX: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn current_shard_idx() -> usize {
  THREAD_SHARD_IDX.try_with(|c| c.get()).unwrap_or(0)
}

#[inline]
const fn shard_index_from_id(id: u64) -> usize {
  ((id >> SLOT_BITS) & SHARD_MASK_U64) as usize
}

#[inline]
const fn encode_job_id(seq: u64, shard_idx: usize, low_slot: u64) -> u64 {
  (seq << SEQ_SHIFT) | (((shard_idx as u64) & SHARD_MASK_U64) << SLOT_BITS) | (low_slot & SLOT_MASK)
}

#[repr(align(64))]
struct AlignedSeq(AtomicU64);

static NEXT_JOB_SEQ: AlignedSeq = AlignedSeq(AtomicU64::new(1));
static SCHEDULERS: LazyLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = LazyLock::new(|| Mutex::new(FastMap::default()));

thread_local! {
  static THREAD_SHARD_IDX: Cell<usize> = Cell::new(NEXT_SHARD_IDX.fetch_add(1, Ordering::Relaxed) & SHARD_MASK);
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Arc<Scheduler>)>> = const { RefCell::new(None) };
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
  fn encode_instant(&self, deadline: Option<Instant>) -> u64 {
    match deadline {
      Some(d) => {
        let ns = d.saturating_duration_since(self.tokio_start).as_nanos();
        u64::try_from(ns).ok().filter(|&v| v != NONE_DEADLINE_NS).unwrap_or(NONE_DEADLINE_NS)
      }
      None => NONE_DEADLINE_NS,
    }
  }
  #[inline]
  fn decode_instant(&self, encoded: u64) -> Option<Instant> {
    if encoded == NONE_DEADLINE_NS {
      return None;
    }
    self.tokio_start.checked_add(Duration::from_nanos(encoded))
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

struct RepeatControl {
  notify: Notify,
  epoch: AtomicU64,
  deadline_ns: AtomicU64,
}
impl RepeatControl {
  #[inline]
  fn new() -> Self {
    Self { notify: Notify::new(), epoch: AtomicU64::new(0), deadline_ns: AtomicU64::new(NONE_DEADLINE_NS) }
  }
  #[inline]
  fn signal_change(&self) {
    self.epoch.fetch_add(1, Ordering::AcqRel);
    self.notify.notify_one();
  }
  #[inline]
  fn set_deadline(&self, clock: &VirtualClock, deadline: Option<Instant>) {
    self.deadline_ns.store(clock.encode_instant(deadline), Ordering::Release);
  }
  #[inline]
  fn load_deadline(&self, clock: &VirtualClock) -> Option<Instant> {
    clock.decode_instant(self.deadline_ns.load(Ordering::Acquire))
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
  shard: Weak<Shard>,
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
  fn new(id: u64, fiber_key: FiberKey, kind: TimerKind, extra: Option<Box<JobExtra>>, signal: AbortSignal, shard: &Arc<Shard>) -> Self {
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
      shard: Arc::downgrade(shard),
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
  fn uncount_if_needed(&self, prev: u8, shard: Option<&Shard>) {
    if prev & FLAG_COUNTED != 0 {
      if let Some(shard) = shard {
        shard.active_count.fetch_sub(1, Ordering::AcqRel);
      } else if let Some(shard) = self.shard.upgrade() {
        shard.active_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
  }
  #[inline]
  fn mark_evicted_and_uncount(&self, shard: &Shard) {
    if self.transition_flags(FLAG_EVICTED, FLAG_COUNTED) & FLAG_COUNTED != 0 {
      shard.active_count.fetch_sub(1, Ordering::AcqRel);
    }
  }
  #[inline]
  fn finish_oneshot(&self, completed_normally: bool, shard: &Shard, sched: &Scheduler) -> bool {
    let set_mask = if completed_normally { FLAG_FINISHED } else { FLAG_FINISHED | FLAG_CANCELLED };
    let prev = self.transition_flags(set_mask, FLAG_RUNNING | FLAG_COUNTED);
    self.uncount_if_needed(prev, Some(shard));
    if prev & FLAG_RUNNING != 0 && sched.running_count.fetch_sub(1, Ordering::AcqRel) == 1 {
      sched.idle_notify.notify_waiters();
    }
    if !completed_normally && prev & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
    }
    prev & FLAG_EVICTED != 0
  }
  #[inline]
  fn mark_cancelled_with(&self, shard: Option<&Shard>) -> (bool, bool) {
    let prev = self.transition_flags(FLAG_CANCELLED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, shard);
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
  fn mark_finished_with(&self, shard: Option<&Shard>) -> bool {
    let prev = self.transition_flags(FLAG_FINISHED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, shard);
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
    self.state().is_some_and(|s| s.shard.upgrade().and_then(|sh| sh.sched()).is_some_and(|sched| f(&sched, s.id)))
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
    let sched = s.shard.upgrade().and_then(|sh| sh.sched()).ok_or(ScheduleError::UnsupportedReschedule)?;
    sched.reschedule_job(s.id, schedule)
  }
  /// Cancels the scheduled timer immediately.
  pub fn cancel(&self) {
    let Some(s) = self.state() else { return };
    if s.has_flag(FLAG_EVICTED) {
      let _ = s.mark_cancelled_with(None);
      return;
    }
    let shard = s.shard.upgrade();
    let (changed, evicted) = s.mark_cancelled_with(shard.as_deref());
    if !evicted && let Some(shard) = shard {
      shard.remove_job_fast(s.id, changed);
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
    let Some(shard) = s.shard.upgrade() else { return Vec::new() };
    let spec = {
      let inner = lock(&shard.inner);
      let Some((_, j)) = inner.get_by_id(s.id) else { return Vec::new() };
      match &j.body {
        JobBody::Repeat(rb) => match &rb.spec {
          RepeatSpec::Every { period } => TimerSchedule::Every(*period),
          RepeatSpec::Cron(state) => TimerSchedule::Cron(state.schedule.clone()),
        },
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

trait IntoRunOutcome {
  fn into_run_outcome(self) -> RunOutcome;
}
impl IntoRunOutcome for () {
  #[inline]
  fn into_run_outcome(self) -> RunOutcome {
    RunOutcome::Completed
  }
}
impl<E: Into<CoreError>> IntoRunOutcome for Result<(), E> {
  #[inline]
  fn into_run_outcome(self) -> RunOutcome {
    match self {
      Ok(()) => RunOutcome::Completed,
      Err(err) => RunOutcome::Failed(err.into()),
    }
  }
}

type FiberSubCell = Arc<OnceLock<AbortSubscription>>;
type EvictedJob = (JobRecord, Option<FiberSubCell>);

#[derive(Clone)]
struct CronJobState {
  schedule: CronSchedule,
  next_target_ms: i64,
}

#[derive(Clone)]
enum RepeatSpec {
  Every { period: Duration },
  Cron(Box<CronJobState>),
}
impl RepeatSpec {
  #[inline]
  const fn kind(&self) -> TimerKind {
    match self {
      Self::Every { .. } => TimerKind::Every,
      Self::Cron(_) => TimerKind::Cron,
    }
  }
  #[inline]
  const fn label(&self) -> &'static str {
    match self {
      Self::Every { .. } => "timer every",
      Self::Cron(_) => "timer cron",
    }
  }
  #[inline]
  fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    matches!(self, Self::Cron(_)) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some())
  }
}

struct RepeatBody {
  spec: RepeatSpec,
  ctrl: Arc<RepeatControl>,
  logical_deadline: Option<Instant>,
  repeat_deadline: Option<Instant>,
}

enum JobBody {
  After(Option<TaskFuture>),
  Repeat(Box<RepeatBody>),
}
impl JobBody {
  #[inline]
  const fn kind(&self) -> TimerKind {
    match self {
      Self::After(_) => TimerKind::After,
      Self::Repeat(rb) => rb.spec.kind(),
    }
  }
  #[inline]
  fn repeat_ctrl(&self) -> Option<&Arc<RepeatControl>> {
    match self {
      Self::Repeat(rb) => Some(&rb.ctrl),
      Self::After(_) => None,
    }
  }
}

#[inline]
fn is_wall_clock_after(body: &JobBody, opts: Option<&JobOptions>) -> bool {
  matches!(body, JobBody::After(_)) && opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some())
}

#[inline]
fn is_wall_clock_repeat(body: &JobBody, opts: Option<&JobOptions>) -> bool {
  matches!(body, JobBody::Repeat(rb) if rb.spec.is_wall_clock(opts))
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
  len: usize,
  sub: FiberSubCell,
}

struct GroupEntry {
  head: u32,
  len: usize,
}

struct ShardInner {
  slots: Vec<Slot>,
  free_head: u32,
  active_head: u32,
  active_len: usize,
  wall_clock_after_jobs: usize,
  wall_clock_repeat_jobs: usize,
  applied_drift_ms: i64,
  overflow_slots: FastMap<u64, usize>,
  fibers: FastMap<FiberKey, FiberEntry>,
  cached_sub: Option<(FiberKey, FiberSubCell)>,
  groups: FastMap<Arc<str>, GroupEntry>,
  heap: TimerHeap,
  immediate_triggers: VecDeque<u64>,
  active_driver: Option<u64>,
  next_driver_gen: u64,
  driver_notified: bool,
  used_bit_set: bool,
  removed: bool,
}

impl Default for ShardInner {
  fn default() -> Self {
    Self {
      slots: Vec::new(),
      free_head: NONE_SLOT,
      active_head: NONE_SLOT,
      active_len: 0,
      wall_clock_after_jobs: 0,
      wall_clock_repeat_jobs: 0,
      applied_drift_ms: 0,
      overflow_slots: FastMap::default(),
      fibers: FastMap::default(),
      cached_sub: None,
      groups: FastMap::default(),
      heap: TimerHeap::default(),
      immediate_triggers: VecDeque::new(),
      active_driver: None,
      next_driver_gen: 0,
      driver_notified: false,
      used_bit_set: false,
      removed: false,
    }
  }
}

#[repr(align(64))]
struct Shard {
  index: usize,
  notify: Notify,
  clock: Arc<VirtualClock>,
  used_shards: Arc<AtomicU32>,
  sched: OnceLock<Weak<Scheduler>>,
  active_count: AtomicUsize,
  live_slots: AtomicUsize,
  group_count: AtomicUsize,
  draining: AtomicBool,
  has_pending_evictions: AtomicBool,
  pending_evictions: Mutex<Vec<u64>>,
  inner: Mutex<ShardInner>,
}

impl Shard {
  fn new(index: usize, clock: Arc<VirtualClock>, used_shards: Arc<AtomicU32>) -> Arc<Self> {
    Arc::new(Self {
      index,
      notify: Notify::new(),
      clock,
      used_shards,
      sched: OnceLock::new(),
      active_count: AtomicUsize::new(0),
      live_slots: AtomicUsize::new(0),
      group_count: AtomicUsize::new(0),
      draining: AtomicBool::new(false),
      has_pending_evictions: AtomicBool::new(false),
      pending_evictions: Mutex::new(Vec::new()),
      inner: Mutex::new(ShardInner::default()),
    })
  }

  #[inline]
  fn sched(&self) -> Option<Arc<Scheduler>> {
    self.sched.get().and_then(Weak::upgrade)
  }

  #[inline]
  fn has_pending_evictions(&self) -> bool {
    self.has_pending_evictions.load(Ordering::Acquire)
  }

  #[inline]
  fn take_pending_evictions(&self, buf: &mut Vec<u64>) {
    if self.has_pending_evictions() {
      let mut pending = lock(&self.pending_evictions);
      self.has_pending_evictions.store(false, Ordering::Release);
      std::mem::swap(&mut *pending, buf);
    }
  }

  fn enqueue_completed_oneshot(&self, job_id: u64) {
    let hit_threshold = {
      let mut pending = lock(&self.pending_evictions);
      let was_empty = pending.is_empty();
      pending.push(job_id);
      if was_empty {
        self.has_pending_evictions.store(true, Ordering::Release);
      }
      pending.len() >= PENDING_EVICT_WAKE_THRESHOLD
    };
    if hit_threshold || self.active_count.load(Ordering::Acquire) == 0 {
      self.notify.notify_one();
    }
  }

  /// Fast-path single-shard job eviction that avoids touching Scheduler's Arc refcount on unnamed cancels.
  fn remove_job_fast(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let mut pending_ids = Vec::new();
    self.take_pending_evictions(&mut pending_ids);
    let (evicted, pending_evicted, should_notify, became_empty) = {
      let mut inner = lock(&self.inner);
      let mut pending_evicted = Vec::new();
      if !pending_ids.is_empty() {
        inner.evict_ids(&pending_ids, self, &mut pending_evicted);
      }
      let drained_empty = !pending_evicted.is_empty() && !inner.needs_driver();
      let (ev, was_top) = if let Some((slot, _)) = inner.get_by_id(job_id) {
        match inner.evict_slot(slot, self) {
          Some((ev, top)) => (Some(ev), top),
          None => (None, false),
        }
      } else {
        (None, false)
      };
      let should_notify = (notify_driver && (was_top || !inner.needs_driver()) && inner.take_notify_token()) || (drained_empty && inner.take_notify_token());
      let became_empty = inner.is_empty() && inner.active_driver.is_none();
      (ev, pending_evicted, should_notify, became_empty)
    };
    let has_named = evicted.as_ref().is_some_and(|(r, _)| r.state.name().is_some()) || pending_evicted.iter().any(|(r, _)| r.state.name().is_some());
    if has_named && let Some(sched) = self.sched() {
      drop_evicted_vec(&sched, pending_evicted);
      drop_evicted_one(&sched, evicted);
    } else {
      drop((pending_evicted, evicted));
    }
    if should_notify {
      self.notify.notify_one();
    }
    if became_empty && let Some(sched) = self.sched() {
      sched.prune_if_idle();
    }
  }
}

impl ShardInner {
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
  fn needs_driver(&self) -> bool {
    !self.heap.deadlines.is_empty() || !self.immediate_triggers.is_empty()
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

  fn evict_ids(&mut self, ids: &[u64], shard: &Shard, out: &mut Vec<EvictedJob>) {
    for &job_id in ids {
      if let Some((slot, _)) = self.get_by_id(job_id)
        && let Some((ev, _)) = self.evict_slot(slot, shard)
      {
        out.push(ev);
      }
    }
  }

  fn insert_job(&mut self, shard: &Arc<Shard>, ctx: Context, fiber_key: FiberKey, body: JobBody, extra: Option<Box<JobExtra>>, signal: AbortSignal) -> (usize, Arc<JobState>, Option<FiberSubCell>) {
    let slot = self.alloc_slot();
    let seq = NEXT_JOB_SEQ.0.fetch_add(1, Ordering::Relaxed);
    let id = if slot < SLOT_MASK as usize {
      encode_job_id(seq, shard.index, slot as u64)
    } else {
      let overflow_id = encode_job_id(seq, shard.index, SLOT_MASK);
      self.overflow_slots.insert(overflow_id, slot);
      overflow_id
    };

    let state = Arc::new(JobState::new(id, fiber_key, body.kind(), extra, signal, shard));
    shard.active_count.fetch_add(1, Ordering::AcqRel);
    if !self.used_bit_set {
      self.used_bit_set = true;
      shard.used_shards.fetch_or(1u32 << shard.index, Ordering::Release);
    }

    let (old_head, fiber_sub_init) = match self.fibers.entry(fiber_key) {
      std::collections::hash_map::Entry::Occupied(mut e) => {
        let entry = e.get_mut();
        entry.len += 1;
        let old = list_link_head(&mut self.slots, &mut entry.head, slot as u32, |r, v| r.fiber_prev = v);
        (old, None)
      }
      std::collections::hash_map::Entry::Vacant(e) => {
        let cached = if self.cached_sub.as_ref().is_some_and(|(k, _)| *k == fiber_key) { self.cached_sub.take().map(|(_, sub)| sub) } else { None };
        if let Some(sub) = cached {
          e.insert(FiberEntry { head: slot as u32, len: 1, sub });
          (NONE_SLOT, None)
        } else {
          let sub = Arc::new(OnceLock::new());
          e.insert(FiberEntry { head: slot as u32, len: 1, sub: Arc::clone(&sub) });
          (NONE_SLOT, Some(sub))
        }
      }
    };

    let old_group = if let Some(ref ex) = state.extra
      && let Some(ref g) = ex.group
    {
      match self.groups.entry(Arc::clone(g)) {
        std::collections::hash_map::Entry::Occupied(mut e) => {
          let entry = e.get_mut();
          entry.len += 1;
          list_link_head(&mut self.slots, &mut entry.head, slot as u32, |r, v| r.group_prev = v)
        }
        std::collections::hash_map::Entry::Vacant(e) => {
          e.insert(GroupEntry { head: slot as u32, len: 1 });
          shard.group_count.fetch_add(1, Ordering::AcqRel);
          NONE_SLOT
        }
      }
    } else {
      NONE_SLOT
    };

    let old_active = list_link_head(&mut self.slots, &mut self.active_head, slot as u32, |r, v| r.active_prev = v);
    if is_wall_clock_after(&body, state.opts()) {
      self.wall_clock_after_jobs += 1;
    } else if is_wall_clock_repeat(&body, state.opts()) {
      self.wall_clock_repeat_jobs += 1;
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
      remaining: Duration::ZERO,
      has_paused_rem: false,
      trigger_queued: false,
    };
    self.slots[slot] = Slot::Occupied(record);
    self.active_len += 1;
    shard.live_slots.store(self.active_len, Ordering::Release);
    (slot, state, fiber_sub_init)
  }

  #[inline]
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord) -> Option<FiberSubCell> {
    let fk = record.state.fiber_key;
    let empty = if let Some(entry) = self.fibers.get_mut(&fk) {
      entry.len = entry.len.saturating_sub(1);
      list_unlink(&mut self.slots, slot as u32, record.fiber_prev, record.fiber_next, Some(&mut entry.head), |r, v| r.fiber_prev = v, |r, v| r.fiber_next = v)
    } else {
      false
    };
    if empty { self.fibers.remove(&fk).and_then(|f| self.cached_sub.replace((fk, f.sub)).map(|(_, old_sub)| old_sub)) } else { None }
  }

  #[inline]
  fn cleanup_evicted_maps(&mut self, slot: usize, record: &JobRecord, shard: &Shard, unlink_group: bool) {
    if slot < NONE_SLOT as usize {
      self.free_head = slot as u32;
    }
    let _ = list_unlink(&mut self.slots, slot as u32, record.active_prev, record.active_next, Some(&mut self.active_head), |r, v| r.active_prev = v, |r, v| r.active_next = v);
    self.active_len -= 1;
    shard.live_slots.store(self.active_len, Ordering::Release);
    if is_wall_clock_after(&record.body, record.state.opts()) {
      self.wall_clock_after_jobs -= 1;
    } else if is_wall_clock_repeat(&record.body, record.state.opts()) {
      self.wall_clock_repeat_jobs -= 1;
    }
    if slot >= SLOT_MASK as usize {
      self.overflow_slots.remove(&record.state.id);
    }
    if unlink_group && let Some(group) = record.state.group() {
      let empty = if let Some(entry) = self.groups.get_mut(group) {
        entry.len = entry.len.saturating_sub(1);
        list_unlink(&mut self.slots, slot as u32, record.group_prev, record.group_next, Some(&mut entry.head), |r, v| r.group_prev = v, |r, v| r.group_next = v)
      } else {
        false
      };
      if empty {
        self.groups.remove(group);
        shard.group_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
  }

  fn evict_slot(&mut self, slot: usize, shard: &Shard) -> Option<(EvictedJob, bool)> {
    let prev_free = self.free_head;
    let record = self.slots.get_mut(slot)?.take_occupied(prev_free)?;
    let was_top = if record.heap_idx != NONE_SLOT { self.heap_remove_at(record.heap_idx as usize) } else { false };
    self.cleanup_evicted_maps(slot, &record, shard, true);
    record.state.mark_evicted_and_uncount(shard);
    if let Some(ctrl) = record.body.repeat_ctrl() {
      ctrl.signal_change();
    }
    let sub = self.unlink_fiber_slot(slot, &record);
    Some(((record, sub), was_top))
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

  fn realign_wall_clock_jobs(&mut self, clock: &VirtualClock, now: Instant, now_ms: i64) {
    if self.wall_clock_after_jobs == 0 && self.wall_clock_repeat_jobs == 0 {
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
          JobBody::After(_) => {
            let opts = j.state.opts();
            let start_at = opts.and_then(|o| o.start_at_ms);
            let has_end = opts.is_some_and(|o| o.end_at_ms.is_some());
            if has_end && !j.state.is_within_end_at(now_ms) {
              Some(set_job_chunk(j, now, Duration::ZERO))
            } else if let Some(start) = start_at
              && let Some(target) = load_ts(&j.state.next_run_ms)
              && (now_ms < start || target == start)
            {
              let target_ms = target.max(start);
              let delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
              Some(set_job_chunk(j, now, delay))
            } else if has_end {
              let heap_rem = if j.heap_idx != NONE_SLOT { self.heap.deadlines[j.heap_idx as usize].saturating_duration_since(now) } else { Duration::ZERO };
              let rem_dl = heap_rem.saturating_add(j.remaining);
              let updated_next = delay_to_ms(rem_dl).and_then(|ms| now_ms.checked_add(ms));
              j.state.set_next_run_ms(updated_next);
              None
            } else {
              None
            }
          }
          JobBody::Repeat(rb) if rb.spec.is_wall_clock(j.state.opts()) => {
            if matches!(rb.spec, RepeatSpec::Every { .. }) {
              let opts = j.state.opts();
              let start_at = opts.and_then(|o| o.start_at_ms);
              let has_end = opts.is_some_and(|o| o.end_at_ms.is_some());
              let waiting_start = start_at.is_some_and(|s| now_ms < s || load_ts(&j.state.next_run_ms) == Some(s));
              if has_end && j.state.is_within_end_at(now_ms) && !waiting_start {
                let chunk_rem = rb.ctrl.load_deadline(clock).map_or(Duration::ZERO, |dl| dl.saturating_duration_since(now));
                let rem_dl = chunk_rem.saturating_add(j.remaining);
                let updated_next = delay_to_ms(rem_dl).and_then(|ms| now_ms.checked_add(ms));
                j.state.set_next_run_ms(updated_next);
              }
            }
            rb.ctrl.notify.notify_one();
            None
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

  fn cancel_and_evict_slot(&mut self, slot: usize, shard: &Shard) -> Option<(EvictedJob, bool)> {
    if let Some(Slot::Occupied(job)) = self.slots.get(slot) {
      let _ = job.state.mark_cancelled_with(Some(shard));
      let _ = job.state.mark_finished_with(Some(shard));
    }
    self.evict_slot(slot, shard)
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
  fn ensure_driver_gen(&mut self) -> Option<u64> {
    self.active_driver.is_none().then(|| {
      self.next_driver_gen = self.next_driver_gen.wrapping_add(1);
      self.active_driver = Some(self.next_driver_gen);
      self.driver_notified = true;
      self.next_driver_gen
    })
  }

  #[inline]
  fn schedule_after_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, delay: Duration) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.heap.peek_deadline();
    let step = self.get_slot_mut(slot).and_then(|j| {
      let mut target_ms = delay_to_ms(delay).and_then(|ms| now_ms.checked_add(ms));
      let (h_idx, dl) = if let Some(opts) = j.state.opts() {
        if opts.max_runs.is_some_and(|max| j.state.runs() >= max) {
          return None;
        }
        let mut eff = delay;
        if let Some(start) = opts.start_at_ms
          && target_ms.is_some_and(|ts| ts < start)
        {
          target_ms = Some(start);
          eff = Duration::from_millis(start.saturating_sub(now_ms).max(0) as u64);
        }
        if let Some(end) = opts.end_at_ms
          && target_ms.is_none_or(|ts| ts > end)
        {
          j.state.set_next_run_ms(None);
          return None;
        }
        let jitter = compute_bounded_jitter(&j.state, now_ms, target_ms);
        set_job_chunk(j, now, eff.saturating_add(jitter))
      } else {
        set_job_chunk(j, now, delay)
      };
      j.state.set_next_run_ms(target_ms);
      Some((h_idx, dl))
    });
    if let Some((h_idx, dl)) = step {
      let maybe_deadline = self.apply_chunk_to_heap(slot, h_idx, dl);
      let driver_gen = self.ensure_driver_gen();
      let needs_wake = driver_gen.is_none() && (prev_top.is_none() || maybe_deadline.is_some_and(|d| prev_top.is_some_and(|top| d < top)));
      (driver_gen, needs_wake && self.take_notify_token(), None)
    } else {
      if let Some(Slot::Occupied(j)) = self.slots.get(slot) {
        let _ = j.state.mark_finished_with(Some(shard));
      }
      let evicted = self.evict_slot(slot, shard).map(|(ev, _)| ev);
      (None, self.active_driver.is_some() && !self.needs_driver() && self.take_notify_token(), evicted)
    }
  }

  #[inline]
  fn schedule_repeat_slot(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, next: NextSchedule) -> (bool, Option<EvictedJob>) {
    let ok = self.get_slot_mut(slot).is_some_and(|job| {
      let planned = match next {
        NextSchedule::Delay { delay, logical } => compute_delay_plan(&job.state, now, now_ms, delay, logical),
        NextSchedule::Cron(cursor) => match &mut job.body {
          JobBody::Repeat(rb) => match &mut rb.spec {
            RepeatSpec::Cron(cron_state) => compute_cron_plan(&job.state, cron_state, now, now_ms, cursor),
            RepeatSpec::Every { .. } => None,
          },
          JobBody::After(_) => None,
        },
        NextSchedule::Evict => None,
      };
      if let Some(plan) = planned {
        job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
        job.remaining = plan.extra_remaining;
        job.has_paused_rem = false;
        job.state.set_next_run_ms(plan.target_ms);
        if let JobBody::Repeat(rb) = &mut job.body {
          rb.repeat_deadline = plan.chunk_deadline;
          rb.logical_deadline = plan.logical_deadline;
          rb.ctrl.set_deadline(&shard.clock, plan.chunk_deadline);
          rb.ctrl.signal_change();
        }
        true
      } else {
        false
      }
    });
    if ok {
      (true, None)
    } else {
      if let Some(Slot::Occupied(j)) = self.slots.get(slot) {
        let _ = j.state.mark_finished_with(Some(shard));
      }
      let evicted = self.evict_slot(slot, shard).map(|(ev, _)| ev);
      (false, evicted)
    }
  }
}

struct RepeatPlan {
  chunk_deadline: Option<Instant>,
  extra_remaining: Duration,
  logical_deadline: Option<Instant>,
  target_ms: Option<i64>,
}

#[inline]
fn split_sleep_chunk(now: Instant, delay: Duration) -> (Option<Instant>, Duration) {
  if delay <= MAX_SLEEP_CHUNK {
    (now.checked_add(delay), Duration::ZERO)
  } else if let Some(dl) = now.checked_add(MAX_SLEEP_CHUNK) {
    (Some(dl), delay.saturating_sub(MAX_SLEEP_CHUNK))
  } else {
    (None, Duration::ZERO)
  }
}

#[inline]
fn compute_delay_plan(state: &JobState, now: Instant, now_ms: i64, delay: Duration, logical: Option<Instant>) -> Option<RepeatPlan> {
  let mut target_ms = delay_to_ms(delay).and_then(|ms| now_ms.checked_add(ms));
  let (chunk_deadline, extra_remaining, logical_deadline) = if let Some(opts) = state.opts() {
    if opts.max_runs.is_some_and(|max| state.runs() >= max) {
      return None;
    }
    let mut eff = delay;
    let mut logical_dl = logical.or_else(|| now.checked_add(delay));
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
      state.set_next_run_ms(None);
      return None;
    }
    let jitter = compute_bounded_jitter(state, now_ms, target_ms);
    let (dl, rem) = split_sleep_chunk(now, eff.saturating_add(jitter));
    (dl, rem, logical_dl)
  } else {
    let (dl, rem) = split_sleep_chunk(now, delay);
    let logical_dl = logical.or_else(|| if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) });
    (dl, rem, logical_dl)
  };
  Some(RepeatPlan { chunk_deadline, extra_remaining, logical_deadline, target_ms })
}

#[inline]
fn compute_cron_plan(state: &JobState, cron_state: &mut CronJobState, now: Instant, now_ms: i64, cursor_ms: i64) -> Option<RepeatPlan> {
  if state.has_reached_max_runs() {
    return None;
  }
  let effective_cursor = state.opts().and_then(|o| o.start_at_ms).map_or(cursor_ms, |start| cursor_ms.max(start.saturating_sub(1)));
  let next = cron_state.schedule.next_utc_millis_after(effective_cursor).filter(|&ts| state.is_within_end_at(ts));
  cron_state.next_target_ms = next.unwrap_or(NONE_TS);
  state.set_next_run_ms(next);
  let target_ms = next?;
  let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
  let jitter = compute_bounded_jitter(state, now_ms, Some(target_ms));
  let (chunk_deadline, extra_remaining) = split_sleep_chunk(now, base_delay.saturating_add(jitter));
  Some(RepeatPlan { chunk_deadline, extra_remaining, logical_deadline: None, target_ms: Some(target_ms) })
}

enum NextSchedule {
  Delay { delay: Duration, logical: Option<Instant> },
  Cron(i64),
  Evict,
}

struct Scheduler {
  runtime_id: RuntimeId,
  runtime: RuntimeHandle,
  idle_notify: Notify,
  clock: Arc<VirtualClock>,
  used_shards: Arc<AtomicU32>,
  running_count: AtomicUsize,
  active_tasks: AtomicUsize,
  draining: AtomicBool,
  removed: AtomicBool,
  by_name: Mutex<FastMap<Arc<str>, u64>>,
  shards: [Arc<Shard>; SHARD_COUNT],
}

#[inline]
fn cached_scheduler_for(id: RuntimeId) -> Option<Arc<Scheduler>> {
  CACHED_SCHED
    .try_with(|cell| {
      let borrow = cell.borrow();
      let (cached_id, sched) = borrow.as_ref()?;
      if *cached_id != id || sched.removed.load(Ordering::Acquire) {
        return None;
      }
      Some(Arc::clone(sched))
    })
    .ok()
    .flatten()
}

/// Returns a shard clone directly from TLS without touching `Scheduler`'s `Arc` refcount.
#[inline]
fn cached_shard_for(id: RuntimeId, shard_idx: usize) -> Option<Arc<Shard>> {
  CACHED_SCHED
    .try_with(|cell| {
      let borrow = cell.borrow();
      let (cached_id, sched) = borrow.as_ref()?;
      if *cached_id != id || sched.removed.load(Ordering::Acquire) {
        return None;
      }
      Some(Arc::clone(&sched.shards[shard_idx]))
    })
    .ok()
    .flatten()
}

#[inline]
fn cache_scheduler(id: RuntimeId, sched: &Arc<Scheduler>) {
  let _ = CACHED_SCHED.try_with(|cell| {
    *cell.borrow_mut() = Some((id, Arc::clone(sched)));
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
      let clock = Arc::new(VirtualClock::new());
      let used_shards = Arc::new(AtomicU32::new(0));
      let shards: [Arc<Shard>; SHARD_COUNT] = std::array::from_fn(|i| Shard::new(i, Arc::clone(&clock), Arc::clone(&used_shards)));
      let sched = Arc::new(Scheduler {
        runtime_id: id,
        runtime: handle.clone(),
        idle_notify: Notify::new(),
        clock,
        used_shards,
        running_count: AtomicUsize::new(0),
        active_tasks: AtomicUsize::new(0),
        draining: AtomicBool::new(false),
        removed: AtomicBool::new(false),
        by_name: Mutex::new(FastMap::default()),
        shards,
      });
      for shard in &sched.shards {
        let _ = shard.sched.set(Arc::downgrade(&sched));
      }
      sched
    })
    .clone();
  cache_scheduler(id, &sched);
  sched
}

#[inline]
fn get_or_create_shard_for(handle: &RuntimeHandle, shard_idx: usize) -> Arc<Shard> {
  let id = handle.id();
  if let Some(shard) = cached_shard_for(id, shard_idx) {
    return shard;
  }
  let sched = get_or_create_scheduler_for(handle);
  Arc::clone(&sched.shards[shard_idx])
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
  let (deadline_opt, extra_rem) = split_sleep_chunk(now, delay);
  job.remaining = extra_rem;
  job.has_paused_rem = false;
  (job.heap_idx, deadline_opt)
}

#[inline]
fn delay_to_ms(d: Duration) -> Option<i64> {
  let sub = if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_millis()) };
  d.as_secs().checked_mul(1_000).and_then(|ms| ms.checked_add(sub)).and_then(|ms| i64::try_from(ms).ok())
}

struct OneshotDispatch {
  state: Arc<JobState>,
  ctx: Context,
  fut: TaskFuture,
}

struct CallbackExitGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  completed_normally: bool,
  running_cleared: bool,
}
impl Drop for CallbackExitGuard {
  fn drop(&mut self) {
    self.running_cleared = true;
    let shard = self.sched.shard_for_id(self.state.id);
    let evicted = self.state.finish_oneshot(self.completed_normally, shard, &self.sched);
    if !evicted {
      if self.sched.draining.load(Ordering::Acquire) || shard.active_count.load(Ordering::Acquire) == 0 {
        shard.remove_job_fast(self.state.id, false);
      } else {
        shard.enqueue_completed_oneshot(self.state.id);
      }
    }
  }
}

fn cleanup_evicted_name(sched: &Scheduler, record: &JobRecord) {
  if let Some(name) = record.state.name() {
    let mut by_name = lock(&sched.by_name);
    if by_name.get(name) == Some(&record.state.id) {
      by_name.remove(name);
    }
  }
}

fn drop_evicted_one(sched: &Scheduler, ev: Option<EvictedJob>) {
  if let Some((record, sub)) = ev {
    cleanup_evicted_name(sched, &record);
    drop((record, sub));
  }
}

fn drop_evicted_vec(sched: &Scheduler, mut vec: Vec<EvictedJob>) {
  if vec.is_empty() {
    return;
  }
  let mut has_named = false;
  for (rec, _) in &vec {
    if rec.state.name().is_some() {
      has_named = true;
      break;
    }
  }
  if has_named {
    let mut by_name = lock(&sched.by_name);
    for (rec, _) in &vec {
      if let Some(name) = rec.state.name()
        && by_name.get(name) == Some(&rec.state.id)
      {
        by_name.remove(name);
      }
    }
  }
  vec.clear();
}

fn drop_evicted_records(sched: &Scheduler, mut vec: Vec<JobRecord>) {
  if vec.is_empty() {
    return;
  }
  let mut has_named = false;
  for rec in &vec {
    if rec.state.name().is_some() {
      has_named = true;
      break;
    }
  }
  if has_named {
    let mut by_name = lock(&sched.by_name);
    for rec in &vec {
      if let Some(name) = rec.state.name()
        && by_name.get(name) == Some(&rec.state.id)
      {
        by_name.remove(name);
      }
    }
  }
  vec.clear();
}

#[inline]
fn install_fiber_sub_outside_lock(shard: &Arc<Shard>, fk: FiberKey, signal: &AbortSignal, fiber: &cordis_core::Fiber, ctx: &Context, sub_cell: FiberSubCell) -> bool {
  let shard_idx = shard.index;
  let abort_shard = Arc::downgrade(shard);
  let abort_sub = signal.on_abort_scoped(move || {
    if let Some(shard) = abort_shard.upgrade()
      && let Some(sched) = shard.sched()
    {
      sched.cancel_fiber_in_shard(shard_idx, fk);
    }
  });
  let _ = sub_cell.set(abort_sub);
  drop(sub_cell);
  if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
    if let Some(sched) = shard.sched() {
      sched.cancel_fiber_in_shard(shard_idx, fk);
    }
    return false;
  }
  true
}

fn check_and_evict_stale_name(sched: &Scheduler, by_name: &mut FastMap<Arc<str>, u64>, name: &str) -> Result<Option<EvictedJob>, ScheduleError> {
  let Some(&existing_id) = by_name.get(name) else {
    return Ok(None);
  };
  let existing_shard = sched.shard_for_id(existing_id);
  let mut pending_ids = Vec::new();
  existing_shard.take_pending_evictions(&mut pending_ids);
  let mut stale = None;
  let mut pending_evicted = Vec::new();
  {
    let mut inner = lock(&existing_shard.inner);
    if !pending_ids.is_empty() {
      inner.evict_ids(&pending_ids, existing_shard, &mut pending_evicted);
    }
    if let Some((existing_slot, existing)) = inner.get_by_id(existing_id) {
      if existing.state.is_active() && is_context_live(&existing.ctx) {
        drop(inner);
        drop(pending_evicted);
        return Err(ScheduleError::DuplicateName);
      }
      stale = inner.cancel_and_evict_slot(existing_slot, existing_shard).map(|(ev, _)| ev);
    }
  }
  by_name.remove(name);
  for (rec, _) in &pending_evicted {
    if let Some(n) = rec.state.name()
      && by_name.get(n) == Some(&rec.state.id)
    {
      by_name.remove(n);
    }
  }
  drop(pending_evicted);
  Ok(stale)
}

fn schedule_after_job(ctx: &Context, fut: TaskFuture, delay: Duration, mut extra: Option<Box<JobExtra>>) -> Result<TimerHandle, ScheduleError> {
  let fiber = ctx.fiber();
  let signal = fiber.signal();
  if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
    return Err(ScheduleError::InactiveContext);
  }
  let Ok(handle) = RuntimeHandle::try_current() else {
    return Err(ScheduleError::RuntimeUnavailable);
  };
  let fk = fiber_key_of(fiber, ctx);
  let shard_idx = current_shard_idx();
  let mut body = JobBody::After(Some(fut));

  enum Step {
    Retry(JobBody, Option<Box<JobExtra>>),
    Ok { state: Arc<JobState>, driver_gen: Option<u64>, should_notify: bool, needs_prune: bool, fiber_sub_init: Option<FiberSubCell> },
    Err { err: ScheduleError, should_notify: bool, needs_prune: bool },
  }

  loop {
    let has_name = extra.as_deref().and_then(|e| e.name.as_ref()).is_some();
    let (sched_opt, shard) = if has_name {
      let sched = get_or_create_scheduler_for(&handle);
      let shard = Arc::clone(&sched.shards[shard_idx]);
      (Some(sched), shard)
    } else {
      (None, get_or_create_shard_for(&handle, shard_idx))
    };

    let now = Instant::now();
    let now_ms = shard.clock.now_ms_at(now);

    let mut pending_ids = Vec::new();
    shard.take_pending_evictions(&mut pending_ids);

    let (mut stale_evicted, mut evicted, mut pending_evicted) = (None, None, Vec::new());

    let step = if let Some(ref sched) = sched_opt {
      let mut by_name = lock(&sched.by_name);
      let name_arc = extra.as_deref().and_then(|e| e.name.clone());
      let dup_res = if let Some(ref key) = name_arc { check_and_evict_stale_name(sched, &mut by_name, key.as_ref()) } else { Ok(None) };
      match dup_res {
        Err(err) => Step::Err { err, should_notify: false, needs_prune: false },
        Ok(stale) => {
          stale_evicted = stale;
          let mut inner = lock(&shard.inner);
          if inner.removed {
            Step::Retry(body, extra)
          } else {
            if !pending_ids.is_empty() {
              inner.evict_ids(&pending_ids, &shard, &mut pending_evicted);
            }
            if shard.draining.load(Ordering::Acquire) {
              let needs_prune = inner.active_driver.is_none() && inner.is_empty();
              let should_notify = !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token();
              Step::Err { err: ScheduleError::Draining, should_notify, needs_prune }
            } else if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
              let needs_prune = inner.active_driver.is_none() && inner.is_empty();
              let should_notify = !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token();
              Step::Err { err: ScheduleError::InactiveContext, should_notify, needs_prune }
            } else {
              let (slot, state, fiber_sub_init) = inner.insert_job(&shard, ctx.clone(), fk, body, extra, signal.clone());
              let (driver_gen, should_notify, ev) = inner.schedule_after_or_evict(&shard, slot, now, now_ms, delay);
              if ev.is_none()
                && let Some(key) = name_arc
              {
                by_name.insert(key, state.id);
              }
              let fiber_sub_init = if ev.is_none() { fiber_sub_init } else { None };
              evicted = ev;
              let needs_prune = driver_gen.is_none() && inner.active_driver.is_none() && inner.is_empty();
              Step::Ok { state, driver_gen, should_notify, needs_prune, fiber_sub_init }
            }
          }
        }
      }
    } else {
      let mut inner = lock(&shard.inner);
      if inner.removed {
        Step::Retry(body, extra)
      } else {
        if !pending_ids.is_empty() {
          inner.evict_ids(&pending_ids, &shard, &mut pending_evicted);
        }
        if shard.draining.load(Ordering::Acquire) {
          let needs_prune = inner.active_driver.is_none() && inner.is_empty();
          let should_notify = !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token();
          Step::Err { err: ScheduleError::Draining, should_notify, needs_prune }
        } else if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
          let needs_prune = inner.active_driver.is_none() && inner.is_empty();
          let should_notify = !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token();
          Step::Err { err: ScheduleError::InactiveContext, should_notify, needs_prune }
        } else {
          let (slot, state, fiber_sub_init) = inner.insert_job(&shard, ctx.clone(), fk, body, extra, signal.clone());
          let (driver_gen, should_notify, ev) = inner.schedule_after_or_evict(&shard, slot, now, now_ms, delay);
          let fiber_sub_init = if ev.is_none() { fiber_sub_init } else { None };
          evicted = ev;
          let needs_prune = driver_gen.is_none() && inner.active_driver.is_none() && inner.is_empty();
          Step::Ok { state, driver_gen, should_notify, needs_prune, fiber_sub_init }
        }
      }
    };

    if !pending_evicted.is_empty() || stale_evicted.is_some() || evicted.is_some() {
      let has_named_ev = stale_evicted.as_ref().is_some_and(|(r, _)| r.state.name().is_some())
        || evicted.as_ref().is_some_and(|(r, _)| r.state.name().is_some())
        || pending_evicted.iter().any(|(r, _)| r.state.name().is_some());
      if has_named_ev && let Some(sched) = sched_opt.as_ref().cloned().or_else(|| shard.sched()) {
        drop_evicted_vec(&sched, pending_evicted);
        drop_evicted_one(&sched, stale_evicted);
        drop_evicted_one(&sched, evicted);
      } else {
        drop((pending_evicted, stale_evicted, evicted));
      }
    }

    let (state, driver_gen, should_notify, needs_prune, fiber_sub_init) = match step {
      Step::Retry(b, e) => {
        body = b;
        extra = e;
        continue;
      }
      Step::Err { err, should_notify, needs_prune } => {
        if needs_prune {
          if let Some(sched) = sched_opt.or_else(|| shard.sched()) {
            sched.prune_if_idle();
          }
        } else if should_notify {
          shard.notify.notify_one();
        }
        return Err(err);
      }
      Step::Ok { state, driver_gen, should_notify, needs_prune, fiber_sub_init } => (state, driver_gen, should_notify, needs_prune, fiber_sub_init),
    };

    if let Some(sub_cell) = fiber_sub_init
      && !install_fiber_sub_outside_lock(&shard, fk, &signal, fiber, ctx, sub_cell)
    {
      if let Some(sched) = sched_opt.or_else(|| shard.sched()) {
        if let Some(driver_gen) = driver_gen {
          sched.spawn_driver(shard_idx, driver_gen);
        } else {
          sched.prune_if_idle();
        }
      }
      return Err(ScheduleError::InactiveContext);
    }

    if needs_prune {
      if let Some(sched) = sched_opt.or_else(|| shard.sched()) {
        sched.prune_if_idle();
      }
    } else if let Some(driver_gen) = driver_gen {
      if let Some(sched) = sched_opt.or_else(|| shard.sched()) {
        sched.spawn_driver(shard_idx, driver_gen);
      }
    } else if should_notify {
      shard.notify.notify_one();
    }
    return Ok(TimerHandle(Some(state)));
  }
}

fn schedule_repeat_job<F, Fut, Out>(ctx: &Context, mut spec: RepeatSpec, mut extra: Option<Box<JobExtra>>, task: F) -> Result<TimerHandle, ScheduleError>
where
  F: FnMut() -> Fut + Send + 'static,
  Fut: Future<Output = Out> + Send + 'static,
  Out: IntoRunOutcome + Send + 'static,
{
  let fiber = ctx.fiber();
  let signal = fiber.signal();
  if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
    return Err(ScheduleError::InactiveContext);
  }
  let Ok(handle) = RuntimeHandle::try_current() else {
    return Err(ScheduleError::RuntimeUnavailable);
  };
  let fk = fiber_key_of(fiber, ctx);
  let shard_idx = current_shard_idx();
  let ctrl = Arc::new(RepeatControl::new());

  enum Step {
    Retry(RepeatSpec, Option<Box<JobExtra>>),
    Ok { state: Arc<JobState>, plan: Option<RepeatPlan>, initial_spec: RepeatSpec, needs_prune: bool, fiber_sub_init: Option<FiberSubCell>, drift_ms: i64 },
    Err { err: ScheduleError, should_notify: bool, needs_prune: bool },
  }

  loop {
    let sched = get_or_create_scheduler_for(&handle);
    let shard = &sched.shards[shard_idx];
    let now = Instant::now();
    let now_ms = sched.clock.now_ms_at(now);
    let drift_ms = sched.clock.drift_ms.load(Ordering::Acquire);

    let mut pending_ids = Vec::new();
    shard.take_pending_evictions(&mut pending_ids);

    let (mut stale_evicted, mut evicted, mut pending_evicted) = (None, None, Vec::new());
    let has_name = extra.as_deref().and_then(|e| e.name.as_ref()).is_some();

    let mut run_insert = |by_name_opt: Option<&mut FastMap<Arc<str>, u64>>, name_arc: Option<Arc<str>>, spec_in: RepeatSpec, extra_in: Option<Box<JobExtra>>| -> Step {
      let mut inner = lock(&shard.inner);
      if inner.removed {
        return Step::Retry(spec_in, extra_in);
      }
      if !pending_ids.is_empty() {
        inner.evict_ids(&pending_ids, shard, &mut pending_evicted);
      }
      if shard.draining.load(Ordering::Acquire) {
        let needs_prune = inner.active_driver.is_none() && inner.is_empty();
        let should_notify = !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token();
        return Step::Err { err: ScheduleError::Draining, should_notify, needs_prune };
      }
      if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
        let needs_prune = inner.active_driver.is_none() && inner.is_empty();
        let should_notify = !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token();
        return Step::Err { err: ScheduleError::InactiveContext, should_notify, needs_prune };
      }

      let body = JobBody::Repeat(Box::new(RepeatBody { spec: spec_in, ctrl: Arc::clone(&ctrl), logical_deadline: None, repeat_deadline: None }));
      let (slot, state, fiber_sub_init) = inner.insert_job(shard, ctx.clone(), fk, body, extra_in, signal.clone());

      let (plan, initial_spec) = {
        let Some(job) = inner.get_slot_mut(slot) else {
          return Step::Err { err: ScheduleError::InactiveContext, should_notify: false, needs_prune: false };
        };
        let planned = match &mut job.body {
          JobBody::Repeat(rb) => match &mut rb.spec {
            RepeatSpec::Every { period } => compute_delay_plan(&job.state, now, now_ms, *period, None),
            RepeatSpec::Cron(cron_state) => compute_cron_plan(&job.state, cron_state, now, now_ms, now_ms),
          },
          JobBody::After(_) => None,
        };
        let cloned_spec = match &job.body {
          JobBody::Repeat(rb) => rb.spec.clone(),
          JobBody::After(_) => RepeatSpec::Every { period: MIN_INTERVAL },
        };
        if let Some(ref p) = planned {
          if let JobBody::Repeat(rb) = &mut job.body {
            rb.repeat_deadline = p.chunk_deadline;
            rb.logical_deadline = p.logical_deadline;
          }
          job.remaining = p.extra_remaining;
          job.has_paused_rem = false;
          job.state.set_next_run_ms(p.target_ms);
          ctrl.set_deadline(&sched.clock, p.chunk_deadline);
        }
        (planned, cloned_spec)
      };

      if plan.is_some() {
        if let (Some(by_name), Some(key)) = (by_name_opt, name_arc) {
          by_name.insert(key, state.id);
        }
        sched.active_tasks.fetch_add(1, Ordering::AcqRel);
        Step::Ok { state, plan, initial_spec, needs_prune: false, fiber_sub_init, drift_ms }
      } else {
        if let Some(Slot::Occupied(j)) = inner.slots.get(slot) {
          let _ = j.state.mark_finished_with(Some(shard));
        }
        evicted = inner.evict_slot(slot, shard).map(|(ev, _)| ev);
        let needs_prune = inner.active_driver.is_none() && inner.is_empty();
        Step::Ok { state, plan: None, initial_spec, needs_prune, fiber_sub_init: None, drift_ms }
      }
    };

    let step = if has_name {
      let mut by_name = lock(&sched.by_name);
      let name_arc = extra.as_deref().and_then(|e| e.name.clone());
      match if let Some(ref key) = name_arc { check_and_evict_stale_name(&sched, &mut by_name, key.as_ref()) } else { Ok(None) } {
        Err(err) => Step::Err { err, should_notify: false, needs_prune: false },
        Ok(stale) => {
          stale_evicted = stale;
          run_insert(Some(&mut by_name), name_arc, spec, extra)
        }
      }
    } else {
      run_insert(None, None, spec, extra)
    };

    drop_evicted_vec(&sched, pending_evicted);
    drop_evicted_one(&sched, stale_evicted);
    drop_evicted_one(&sched, evicted);

    let (state, plan, initial_spec, needs_prune, fiber_sub_init, init_drift) = match step {
      Step::Retry(s, e) => {
        spec = s;
        extra = e;
        continue;
      }
      Step::Err { err, should_notify, needs_prune } => {
        if needs_prune {
          sched.prune_if_idle();
        } else if should_notify {
          shard.notify.notify_one();
        }
        return Err(err);
      }
      Step::Ok { state, plan, initial_spec, needs_prune, fiber_sub_init, drift_ms } => (state, plan, initial_spec, needs_prune, fiber_sub_init, drift_ms),
    };

    if let Some(sub_cell) = fiber_sub_init
      && !install_fiber_sub_outside_lock(shard, fk, &signal, fiber, ctx, sub_cell)
    {
      if plan.is_some() {
        sched.active_tasks.fetch_sub(1, Ordering::AcqRel);
      }
      sched.prune_if_idle();
      return Err(ScheduleError::InactiveContext);
    }

    if let Some(plan) = plan {
      let guard = RepeatLoopGuard { sched: Arc::clone(&sched), state: Arc::clone(&state), running_cleared: true, cancelled: false };
      let loop_ctx = ctx.clone();
      let loop_ctrl = Arc::clone(&ctrl);
      let loop_fut = repeat_loop(guard, loop_ctx, loop_ctrl, initial_spec, plan, init_drift, task);
      match ctx.fiber().task(loop_fut) {
        Ok(tracked) => {
          sched.runtime.spawn(tracked);
        }
        Err(_) => {
          sched.cancel_running_job(&state, state.id);
          sched.prune_if_idle();
          return Err(ScheduleError::InactiveContext);
        }
      }
    } else if needs_prune {
      sched.prune_if_idle();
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
  fn shard_for_id(&self, id: u64) -> &Arc<Shard> {
    &self.shards[shard_index_from_id(id)]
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

  #[inline]
  fn total_active_count(&self) -> usize {
    let mut mask = self.used_shards.load(Ordering::Acquire);
    let mut sum = 0usize;
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      sum += self.shards[idx].active_count.load(Ordering::Acquire);
    }
    sum
  }

  #[inline]
  fn total_live_slots(&self) -> usize {
    let mut mask = self.used_shards.load(Ordering::Acquire);
    let mut sum = 0usize;
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      sum += self.shards[idx].live_slots.load(Ordering::Acquire);
    }
    sum
  }

  fn spawn_driver(self: &Arc<Self>, shard_idx: usize, driver_gen: u64) {
    self.active_tasks.fetch_add(1, Ordering::AcqRel);
    let guard = DriverDropGuard { sched: Arc::clone(self), shard_idx, driver_gen, disarmed: false };
    self.runtime.spawn(driver_loop(guard));
  }

  #[inline]
  fn wake_or_spawn(self: &Arc<Self>, shard_idx: usize, driver_gen: Option<u64>) {
    if let Some(driver_gen) = driver_gen {
      self.spawn_driver(shard_idx, driver_gen);
    } else {
      self.shards[shard_idx].notify.notify_one();
    }
  }

  #[inline]
  fn mark_running(&self, state: &JobState) {
    if state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0 {
      self.running_count.fetch_add(1, Ordering::AcqRel);
    }
  }

  #[inline]
  fn clear_running(&self, state: &JobState) -> u8 {
    let prev = state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    if prev & FLAG_RUNNING != 0 && self.running_count.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.idle_notify.notify_waiters();
    }
    prev
  }

  #[inline]
  fn run_drained_shard<R, D>(self: &Arc<Self>, shard_idx: usize, f: impl FnOnce(&Arc<Shard>, &mut ShardInner) -> (R, D, Option<u64>, bool)) -> R {
    let shard = &self.shards[shard_idx];
    let mut pending_ids = Vec::new();
    shard.take_pending_evictions(&mut pending_ids);
    let (res, to_drop, pending_evicted, spawn_driver, should_notify) = {
      let mut inner = lock(&shard.inner);
      let mut pending_evicted = Vec::new();
      if !pending_ids.is_empty() {
        inner.evict_ids(&pending_ids, shard, &mut pending_evicted);
      }
      let drained_empty = !pending_evicted.is_empty() && !inner.needs_driver();
      let (res, to_drop, spawn_driver, notify) = f(shard, &mut inner);
      let should_notify = notify || (drained_empty && inner.take_notify_token());
      (res, to_drop, pending_evicted, spawn_driver, should_notify)
    };
    drop_evicted_vec(self, pending_evicted);
    drop(to_drop);
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(shard_idx, spawn_driver);
    }
    res
  }

  #[inline]
  fn evict_one_in_shard(self: &Arc<Self>, shard_idx: usize, pick: impl FnOnce(&Arc<Shard>, &mut ShardInner) -> Option<(usize, bool)>) -> bool {
    let mut evicted_out = None;
    let res = self.run_drained_shard(shard_idx, |shard, inner| {
      let (changed, evicted, was_top) = if let Some((slot, notify)) = pick(shard, inner) {
        match inner.evict_slot(slot, shard) {
          Some((ev, top)) => (notify, Some(ev), top),
          None => (notify, None, false),
        }
      } else {
        (false, None, false)
      };
      evicted_out = evicted;
      let notify = changed && (was_top || !inner.needs_driver()) && inner.take_notify_token();
      (changed, (), None, notify)
    });
    drop_evicted_one(self, evicted_out);
    if self.shards[shard_idx].live_slots.load(Ordering::Acquire) == 0 && self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
    res
  }

  fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let id = {
      let by_name = lock(&self.by_name);
      match by_name.get(name).copied() {
        Some(id) => id,
        None => return false,
      }
    };
    let shard_idx = shard_index_from_id(id);
    self.evict_one_in_shard(shard_idx, |shard, inner| {
      let (slot, rec) = inner.get_by_id(id).filter(|(_, j)| j.state.is_active())?;
      let (changed, _) = rec.state.mark_cancelled_with(Some(shard));
      Some((slot, changed))
    })
  }

  fn cancel_fiber_in_shard(self: &Arc<Self>, shard_idx: usize, fiber_key: FiberKey) {
    let mut evicted_recs = Vec::new();
    let mut drop_sub = None;
    let mut drop_cached_sub = None;
    self.run_drained_shard(shard_idx, |shard, inner| {
      if inner.cached_sub.as_ref().is_some_and(|(k, _)| *k == fiber_key) {
        drop_cached_sub = inner.cached_sub.take().map(|(_, s)| s);
      }
      if let Some(entry) = inner.fibers.remove(&fiber_key) {
        evicted_recs.reserve(entry.len);
        let (mut uncount_total, mut marked, mut first_heap, mut cur) = (0usize, 0usize, NONE_SLOT, entry.head);
        while cur != NONE_SLOT {
          let idx = cur as usize;
          let prev_free = inner.free_head;
          let Some(record) = inner.slots.get_mut(idx).and_then(|s| s.take_occupied(prev_free)) else { break };
          cur = record.fiber_next;
          inner.batch_mark_heap(record.heap_idx, &mut marked, &mut first_heap);
          inner.cleanup_evicted_maps(idx, &record, shard, true);
          uncount_total += record.state.mark_cancelled_and_finished_batch();
          if let Some(ctrl) = record.body.repeat_ctrl() {
            ctrl.signal_change();
          }
          evicted_recs.push(record);
        }
        inner.batch_finish_heap(marked, first_heap);
        if uncount_total > 0 {
          shard.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
        }
        drop_sub = Some(entry.sub);
      }
      let notify = !evicted_recs.is_empty() && inner.active_driver.is_some() && inner.take_notify_token();
      ((), (), None, notify)
    });
    drop_evicted_records(self, evicted_recs);
    drop((drop_sub, drop_cached_sub));
    if self.shards[shard_idx].live_slots.load(Ordering::Acquire) == 0 && self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
  }

  fn cancel_group(self: &Arc<Self>, group: &str) -> usize {
    let mut total = 0usize;
    let mut all_evicted = Vec::new();
    let mut all_subs = Vec::new();
    let mut mask = self.used_shards.load(Ordering::Acquire);
    while mask != 0 {
      let shard_idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      if self.shards[shard_idx].group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let cancelled = self.run_drained_shard(shard_idx, |shard, inner| {
        let Some(entry) = inner.groups.remove(group) else {
          return (0usize, (), None, false);
        };
        let head = entry.head;
        shard.group_count.fetch_sub(1, Ordering::AcqRel);
        let (mut uncount_total, mut marked, mut first_heap, mut cur) = (0usize, 0usize, NONE_SLOT, head);
        let start_len = all_evicted.len();
        while cur != NONE_SLOT {
          let idx = cur as usize;
          let prev_free = inner.free_head;
          let Some(record) = inner.slots.get_mut(idx).and_then(|s| s.take_occupied(prev_free)) else { break };
          cur = record.group_next;
          inner.batch_mark_heap(record.heap_idx, &mut marked, &mut first_heap);
          inner.cleanup_evicted_maps(idx, &record, shard, false);
          if let Some(sub) = inner.unlink_fiber_slot(idx, &record) {
            all_subs.push(sub);
          }
          uncount_total += record.state.mark_cancelled_and_finished_batch();
          if let Some(ctrl) = record.body.repeat_ctrl() {
            ctrl.signal_change();
          }
          all_evicted.push(record);
        }
        inner.batch_finish_heap(marked, first_heap);
        if uncount_total > 0 {
          shard.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
        }
        let notify = all_evicted.len() > start_len && inner.active_driver.is_some() && inner.take_notify_token();
        (uncount_total, (), None, notify)
      });
      total += cancelled;
    }
    drop_evicted_records(self, all_evicted);
    drop(all_subs);
    if self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
    total
  }

  #[inline]
  fn pause_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
    let Some(Slot::Occupied(job)) = inner.slots.get_mut(slot) else {
      return (false, false);
    };
    if !job.state.is_active() || job.state.is_paused() || (matches!(job.body, JobBody::After(_)) && job.state.has_flag(FLAG_RUNNING)) {
      return (false, false);
    }
    let prev = job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
    job.state.set_next_run_ms(None);
    job.reschedule_gen = job.reschedule_gen.wrapping_add(1);

    match &mut job.body {
      JobBody::After(_) => {
        let h_idx = job.heap_idx;
        job.heap_idx = NONE_SLOT;
        if prev & FLAG_RUNNING == 0 {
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
      JobBody::Repeat(rb) => {
        let keep_rem = match &rb.spec {
          RepeatSpec::Cron(state) => state.next_target_ms == NONE_TS,
          RepeatSpec::Every { .. } => true,
        };
        if prev & FLAG_RUNNING == 0 && keep_rem {
          if let Some(deadline) = rb.ctrl.load_deadline(&self.clock).or(rb.repeat_deadline) {
            job.remaining = deadline.saturating_duration_since(now).saturating_add(job.remaining);
            job.has_paused_rem = true;
          } else {
            job.remaining = Duration::ZERO;
            job.has_paused_rem = false;
          }
        } else {
          job.remaining = Duration::ZERO;
          job.has_paused_rem = false;
        }
        rb.repeat_deadline = None;
        rb.ctrl.set_deadline(&self.clock, None);
        rb.ctrl.signal_change();
        (true, false)
      }
    }
  }

  fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let now = self.now_on_runtime();
    let shard = self.shard_for_id(job_id);
    let (paused, should_notify) = {
      let mut inner = lock(&shard.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else {
        return false;
      };
      let (paused, was_top) = self.pause_slot_locked(&mut inner, slot, now);
      (paused, paused && was_top && inner.take_notify_token())
    };
    if should_notify {
      shard.notify.notify_one();
    }
    paused
  }

  fn pause_group(self: &Arc<Self>, group: &str) -> usize {
    let now = self.now_on_runtime();
    let mut total = 0usize;
    let mut mask = self.used_shards.load(Ordering::Acquire);
    while mask != 0 {
      let shard_idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      let shard = &self.shards[shard_idx];
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let (count, should_notify) = {
        let mut inner = lock(&shard.inner);
        let Some(mut cur) = inner.groups.get(group).map(|e| e.head) else {
          continue;
        };
        let (mut count, mut any_top) = (0usize, false);
        while cur != NONE_SLOT {
          let slot = cur as usize;
          let next = match inner.slots.get(slot) {
            Some(Slot::Occupied(j)) => j.group_next,
            _ => break,
          };
          let (paused, was_top) = self.pause_slot_locked(&mut inner, slot, now);
          if paused {
            count += 1;
            any_top |= was_top;
          }
          cur = next;
        }
        (count, any_top && inner.take_notify_token())
      };
      if should_notify {
        shard.notify.notify_one();
      }
      total += count;
    }
    total
  }

  #[inline]
  fn resume_slot_locked(&self, shard: &Shard, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> Option<(Option<u64>, bool, Option<EvictedJob>)> {
    let job = inner.get_slot_mut(slot).filter(|j| j.state.is_active() && j.state.is_paused())?;
    let prev = job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
    if prev & FLAG_RUNNING != 0 {
      if let Some(ctrl) = job.body.repeat_ctrl() {
        ctrl.signal_change();
      }
      return Some((None, false, None));
    }
    let saved_rem = job.has_paused_rem.then_some(job.remaining);
    job.has_paused_rem = false;
    job.remaining = Duration::ZERO;
    match &job.body {
      JobBody::After(_) => {
        let delay = saved_rem.unwrap_or(Duration::ZERO);
        Some(inner.schedule_after_or_evict(shard, slot, now, now_ms, delay))
      }
      JobBody::Repeat(rb) => {
        let next_sched = match &rb.spec {
          RepeatSpec::Every { period } => NextSchedule::Delay { delay: saved_rem.unwrap_or(*period), logical: None },
          RepeatSpec::Cron(_) => match saved_rem {
            Some(delay) => NextSchedule::Delay { delay, logical: now.checked_add(delay) },
            None => NextSchedule::Cron(now_ms),
          },
        };
        let (_, ev) = inner.schedule_repeat_slot(shard, slot, now, now_ms, next_sched);
        Some((None, false, ev))
      }
    }
  }

  fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let now = self.now_on_runtime();
    let now_ms = self.clock.now_ms_at(now);
    let shard_idx = shard_index_from_id(job_id);
    let shard = &self.shards[shard_idx];
    let (spawn_driver, should_notify, evicted) = {
      let mut inner = lock(&shard.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else {
        return false;
      };
      let Some(res) = self.resume_slot_locked(shard, &mut inner, slot, now, now_ms) else {
        return false;
      };
      res
    };
    drop_evicted_one(self, evicted);
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(shard_idx, spawn_driver);
    }
    true
  }

  fn resume_group(self: &Arc<Self>, group: &str) -> usize {
    let now = self.now_on_runtime();
    let now_ms = self.clock.now_ms_at(now);
    let mut total = 0usize;
    let mut all_evicted = Vec::new();
    let mut mask = self.used_shards.load(Ordering::Acquire);
    while mask != 0 {
      let shard_idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      let shard = &self.shards[shard_idx];
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let (count, spawn_driver, should_notify) = {
        let mut inner = lock(&shard.inner);
        let Some(mut cur) = inner.groups.get(group).map(|e| e.head) else {
          continue;
        };
        let (mut count, mut spawn_driver, mut should_notify) = (0usize, None, false);
        while cur != NONE_SLOT {
          let slot = cur as usize;
          let next = match inner.slots.get(slot) {
            Some(Slot::Occupied(j)) => j.group_next,
            _ => break,
          };
          if let Some((dg, notify, ev)) = self.resume_slot_locked(shard, &mut inner, slot, now, now_ms) {
            count += 1;
            spawn_driver = spawn_driver.or(dg);
            should_notify |= notify;
            all_evicted.extend(ev);
          }
          cur = next;
        }
        (count, spawn_driver, should_notify)
      };
      if spawn_driver.is_some() || should_notify {
        self.wake_or_spawn(shard_idx, spawn_driver);
      }
      total += count;
    }
    drop_evicted_vec(self, all_evicted);
    total
  }

  #[inline]
  fn reschedule_slot_locked(
    self: &Arc<Self>, shard: &Shard, inner: &mut ShardInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64,
  ) -> Result<(Option<u64>, bool, Option<EvictedJob>), ScheduleError> {
    if shard.draining.load(Ordering::Acquire) {
      return Err(ScheduleError::Draining);
    }
    let Some(job) = inner.get_slot_mut(slot) else {
      return Err(ScheduleError::UnsupportedReschedule);
    };
    let flags = job.state.flags.load(Ordering::Acquire);
    if flags & (FLAG_CANCELLED | FLAG_FINISHED) != 0 || job.state.signal.is_aborted() || !is_context_live(&job.ctx) {
      return Err(ScheduleError::UnsupportedReschedule);
    }
    let is_after = matches!(job.body, JobBody::After(_));
    let was_wall_clock_repeat = is_wall_clock_repeat(&job.body, job.state.opts());
    let (next_sched, paused_rem) = match (&mut job.body, schedule) {
      (JobBody::After(fut), TimerSchedule::After(delay)) => {
        if fut.is_none() || flags & FLAG_RUNNING != 0 || job.trigger_queued {
          return Err(ScheduleError::UnsupportedReschedule);
        }
        (NextSchedule::Delay { delay, logical: None }, Some(delay))
      }
      (JobBody::Repeat(rb), TimerSchedule::Every(period)) => {
        let period = period.max(MIN_INTERVAL);
        match &mut rb.spec {
          RepeatSpec::Every { period: cur_period } => *cur_period = period,
          spec => {
            *spec = RepeatSpec::Every { period };
            job.state.kind.store(TimerKind::Every as u8, Ordering::Release);
          }
        }
        (NextSchedule::Delay { delay: period, logical: None }, Some(period))
      }
      (JobBody::Repeat(rb), TimerSchedule::Cron(cron)) => {
        let cron = apply_cron_options(cron, job.state.extra.as_deref())?;
        rb.spec = RepeatSpec::Cron(Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS }));
        job.state.kind.store(TimerKind::Cron as u8, Ordering::Release);
        (NextSchedule::Cron(now_ms), None)
      }
      _ => return Err(ScheduleError::UnsupportedReschedule),
    };
    let is_now_wall_clock_repeat = is_wall_clock_repeat(&job.body, job.state.opts());

    job.trigger_queued = false;
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.logical_deadline = None;
    }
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
      if let JobBody::Repeat(rb) = &mut job.body {
        rb.repeat_deadline = None;
        rb.ctrl.set_deadline(&self.clock, None);
        rb.ctrl.signal_change();
      }
      if !was_wall_clock_repeat && is_now_wall_clock_repeat {
        inner.wall_clock_repeat_jobs += 1;
      } else if was_wall_clock_repeat && !is_now_wall_clock_repeat {
        inner.wall_clock_repeat_jobs -= 1;
      }
      return Ok((None, false, None));
    }
    job.remaining = Duration::ZERO;
    job.has_paused_rem = false;
    if !was_wall_clock_repeat && is_now_wall_clock_repeat {
      inner.wall_clock_repeat_jobs += 1;
    } else if was_wall_clock_repeat && !is_now_wall_clock_repeat {
      inner.wall_clock_repeat_jobs -= 1;
    }
    if is_after {
      let delay = match next_sched {
        NextSchedule::Delay { delay, .. } => delay,
        _ => Duration::ZERO,
      };
      let (driver_gen, should_notify, evicted) = inner.schedule_after_or_evict(shard, slot, now, now_ms, delay);
      Ok((driver_gen, should_notify, evicted))
    } else {
      let (_, evicted) = inner.schedule_repeat_slot(shard, slot, now, now_ms, next_sched);
      Ok((None, false, evicted))
    }
  }

  fn reschedule_job(self: &Arc<Self>, job_id: u64, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let now = self.now_on_runtime();
    let now_ms = self.clock.now_ms_at(now);
    let shard_idx = shard_index_from_id(job_id);
    let mut evicted = None;
    let res = self.run_drained_shard(shard_idx, |shard, inner| {
      let outcome = match inner.get_by_id(job_id) {
        Some((slot, _)) => self.reschedule_slot_locked(shard, inner, slot, schedule, now, now_ms),
        None => Err(ScheduleError::UnsupportedReschedule),
      };
      match outcome {
        Ok((spawn_driver, should_notify, ev)) => {
          evicted = ev;
          (Ok(()), (), spawn_driver, should_notify)
        }
        Err(err) => (Err(err), (), None, false),
      }
    });
    drop_evicted_one(self, evicted);
    res
  }

  fn reschedule_by_name(self: &Arc<Self>, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    let now = self.now_on_runtime();
    let now_ms = self.clock.now_ms_at(now);
    let id = {
      let by_name = lock(&self.by_name);
      match by_name.get(name).copied() {
        Some(id) => id,
        None => return Ok(false),
      }
    };
    let shard_idx = shard_index_from_id(id);
    let mut evicted = None;
    let res = self.run_drained_shard(shard_idx, |shard, inner| {
      let outcome = match inner.get_by_id(id).filter(|(_, j)| j.state.is_active()) {
        Some((slot, _)) => self.reschedule_slot_locked(shard, inner, slot, schedule, now, now_ms).map(Some),
        None => Ok(None),
      };
      match outcome {
        Ok(Some((spawn_driver, should_notify, ev))) => {
          evicted = ev;
          (Ok(true), (), spawn_driver, should_notify)
        }
        Ok(None) => (Ok(false), (), None, false),
        Err(err) => (Err(err), (), None, false),
      }
    });
    drop_evicted_one(self, evicted);
    res
  }

  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    let shard_idx = shard_index_from_id(job_id);
    let shard = &self.shards[shard_idx];
    if shard.draining.load(Ordering::Acquire) {
      return false;
    }
    let (spawn_driver, should_notify) = {
      let mut inner = lock(&shard.inner);
      if shard.draining.load(Ordering::Acquire) {
        return false;
      }
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.has_flag(FLAG_RUNNING) && !j.trigger_queued && !j.state.has_reached_max_runs()) else {
        return false;
      };
      match &job.body {
        JobBody::After(f) => {
          if f.is_none() {
            return false;
          }
          job.trigger_queued = true;
          inner.immediate_triggers.push_back(job_id);
          let spawn_driver = inner.ensure_driver_gen();
          let should_notify = spawn_driver.is_none() && inner.take_notify_token();
          (spawn_driver, should_notify)
        }
        JobBody::Repeat(rb) => {
          job.trigger_queued = true;
          rb.ctrl.signal_change();
          (None, false)
        }
      }
    };
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(shard_idx, spawn_driver);
    }
    true
  }

  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let shard = self.shard_for_id(job_id);
    let _ = state.mark_cancelled_with(Some(shard));
    let evicted = state.mark_finished_with(Some(shard));
    let _ = self.clear_running(state);
    if !evicted {
      shard.remove_job_fast(job_id, true);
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
    for shard in &self.shards {
      shard.draining.store(true, Ordering::Release);
    }
    let mut all_evicted = Vec::new();
    let mut all_pending_evicted = Vec::new();
    for shard in &self.shards {
      let mut pending_ids = Vec::new();
      shard.take_pending_evictions(&mut pending_ids);
      let should_notify = {
        let mut inner = lock(&shard.inner);
        if !pending_ids.is_empty() {
          inner.evict_ids(&pending_ids, shard, &mut all_pending_evicted);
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
            if let Some((ev, _)) = inner.cancel_and_evict_slot(slot, shard) {
              all_evicted.push(ev);
            }
          } else {
            let _ = inner.heap_remove_slot(slot);
            if let Some(Slot::Occupied(j)) = inner.slots.get(slot)
              && let Some(ctrl) = j.body.repeat_ctrl()
            {
              ctrl.signal_change();
            }
          }
          cur = next;
        }
        inner.active_driver.is_some() && inner.take_notify_token()
      };
      if should_notify {
        shard.notify.notify_one();
      }
    }
    drop_evicted_vec(self, all_pending_evicted);
    drop_evicted_vec(self, all_evicted);
    if self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
    if self.wait_idle_inner(timeout).await {
      DrainOutcome::Idle
    } else {
      let remaining = self.running_count.load(Ordering::Acquire);
      if remaining == 0 { DrainOutcome::Idle } else { DrainOutcome::TimedOut { remaining } }
    }
  }

  fn prune_if_idle(self: &Arc<Self>) {
    if self.removed.load(Ordering::Acquire) || self.active_tasks.load(Ordering::Acquire) != 0 || self.total_live_slots() != 0 {
      return;
    }
    let mut map = lock(&SCHEDULERS);
    if self.removed.load(Ordering::Acquire) || self.active_tasks.load(Ordering::Acquire) != 0 || self.total_live_slots() != 0 {
      return;
    }
    let mut guards = Vec::with_capacity(SHARD_COUNT);
    for shard in &self.shards {
      let inner = lock(&shard.inner);
      if inner.active_driver.is_some() || !inner.is_empty() {
        return;
      }
      guards.push(inner);
    }
    if self.active_tasks.load(Ordering::Acquire) != 0 {
      return;
    }
    let mut dropped_subs = Vec::new();
    for inner in &mut guards {
      inner.heap.clear();
      inner.immediate_triggers.clear();
      inner.groups.clear();
      if let Some((_, sub)) = inner.cached_sub.take() {
        dropped_subs.push(sub);
      }
      inner.removed = true;
    }
    lock(&self.by_name).clear();
    if map.get(&self.runtime_id).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.runtime_id);
      self.removed.store(true, Ordering::Release);
    }
    drop(guards);
    drop(map);
    drop(dropped_subs);
  }
}

struct DriverDropGuard {
  sched: Arc<Scheduler>,
  shard_idx: usize,
  driver_gen: u64,
  disarmed: bool,
}
impl DriverDropGuard {
  fn release_locked(sched: &Arc<Scheduler>, inner: &mut ShardInner, driver_gen: u64) {
    if inner.active_driver == Some(driver_gen) {
      inner.active_driver = None;
      sched.active_tasks.fetch_sub(1, Ordering::AcqRel);
    }
  }
}
impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    if self.disarmed {
      return;
    }
    {
      let mut inner = lock(&self.sched.shards[self.shard_idx].inner);
      Self::release_locked(&self.sched, &mut inner, self.driver_gen);
    }
    self.disarmed = true;
    self.sched.prune_if_idle();
  }
}

struct RepeatLoopGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  running_cleared: bool,
  cancelled: bool,
}
impl RepeatLoopGuard {
  #[inline]
  fn clear_running(&mut self) -> u8 {
    if !self.running_cleared {
      self.running_cleared = true;
      self.sched.clear_running(&self.state)
    } else {
      self.state.flags.load(Ordering::Acquire)
    }
  }
}
impl Drop for RepeatLoopGuard {
  fn drop(&mut self) {
    let _ = self.clear_running();
    if !self.state.has_flag(FLAG_EVICTED) {
      let shard = self.sched.shard_for_id(self.state.id);
      if self.cancelled || self.state.is_cancelled() {
        let _ = self.state.mark_cancelled_with(Some(shard));
      }
      let _ = self.state.mark_finished_with(Some(shard));
      shard.remove_job_fast(self.state.id, false);
    }
    self.sched.active_tasks.fetch_sub(1, Ordering::AcqRel);
    self.sched.prune_if_idle();
  }
}

fn compute_next_repeat_schedule(spec: &mut RepeatSpec, state: &JobState, now: Instant, now_ms: i64, was_rescheduled: bool, due_deadline: Option<Instant>, cron_target_ms: Option<i64>) -> NextSchedule {
  let misfire = state.opts().and_then(|o| o.misfire);
  match spec {
    RepeatSpec::Every { period } => {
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
      NextSchedule::Delay { delay, logical }
    }
    RepeatSpec::Cron(cron_state) => {
      let policy = misfire.unwrap_or(MisfirePolicy::Skip);
      if !was_rescheduled
        && policy == MisfirePolicy::FireOnceNow
        && let Some(target) = cron_target_ms
      {
        return match cron_state.schedule.next_utc_millis_after(target).filter(|&ts| state.is_within_end_at(ts)) {
          None => NextSchedule::Evict,
          Some(next) if next <= now_ms => {
            cron_state.next_target_ms = now_ms;
            NextSchedule::Delay { delay: Duration::ZERO, logical: Some(now) }
          }
          Some(_) => NextSchedule::Cron(target),
        };
      }
      let cursor = if was_rescheduled {
        now_ms
      } else if policy == MisfirePolicy::Burst {
        cron_target_ms.unwrap_or(now_ms)
      } else {
        cron_target_ms.map_or(now_ms, |t| t.max(now_ms))
      };
      NextSchedule::Cron(cursor)
    }
  }
}

fn prepare_after_dispatch_slot(
  inner: &mut ShardInner, shard: &Shard, sched: &Scheduler, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool,
) -> (Option<OneshotDispatch>, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else {
    return (None, None);
  };
  if is_manual_trigger && (job.state.is_cancelled() || !is_context_live(&job.ctx)) {
    return (None, inner.cancel_and_evict_slot(slot, shard).map(|(ev, _)| ev));
  }
  if job.state.has_flag(FLAG_RUNNING) {
    return (None, None);
  }
  if job.state.has_reached_max_runs() {
    let _ = job.state.mark_finished_with(Some(shard));
    return (None, inner.evict_slot(slot, shard).map(|(ev, _)| ev));
  }
  if !is_manual_trigger && !job.has_paused_rem && !job.remaining.is_zero() {
    let rem = job.remaining;
    inner.schedule_chunk(slot, now, rem);
    return (None, None);
  }
  if !is_manual_trigger {
    if let Some(start) = job.state.opts().and_then(|o| o.start_at_ms)
      && now_ms < start
    {
      inner.schedule_chunk(slot, now, Duration::from_millis((start - now_ms) as u64));
      return (None, None);
    }
    if !job.state.is_within_end_at(now_ms) {
      let _ = job.state.mark_finished_with(Some(shard));
      return (None, inner.evict_slot(slot, shard).map(|(ev, _)| ev));
    }
  }
  if !is_manual_trigger {
    job.remaining = Duration::ZERO;
    job.has_paused_rem = false;
  }
  let fut = match &mut job.body {
    JobBody::After(fut_slot) => {
      let Some(fut) = fut_slot.take() else { return (None, None) };
      job.state.set_next_run_ms(None);
      fut
    }
    JobBody::Repeat(_) => return (None, None),
  };

  sched.mark_running(&job.state);
  job.state.record_run(now_ms);
  let state = Arc::clone(&job.state);
  let ctx = job.ctx.clone();
  if is_manual_trigger {
    let _ = inner.heap_remove_slot(slot);
  }
  (Some(OneshotDispatch { state, ctx, fut }), None)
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

async fn run_guarded_task_fut(st: &JobState, task_ctx: &Context, mut fut: TaskFuture) -> RunOutcome {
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
  let timeout_dur = st.opts().and_then(|o| o.run_timeout);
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

async fn run_guarded_generic_fut<Fut, Out>(st: &JobState, task_ctx: &Context, fut: Fut) -> RunOutcome
where
  Fut: Future<Output = Out>,
  Out: IntoRunOutcome,
{
  if st.is_cancelled() || !is_context_live(task_ctx) {
    return RunOutcome::Cancelled;
  }
  let mut fut = pin!(fut);
  match std::future::poll_fn(|cx| Poll::Ready(std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))))).await {
    Ok(Poll::Ready(out)) => return out.into_run_outcome(),
    Err(payload) => return RunOutcome::Panicked(payload),
    Ok(Poll::Pending) => {}
  }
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
    match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
      Ok(Poll::Ready(out)) => Poll::Ready(out.into_run_outcome()),
      Ok(Poll::Pending) => Poll::Pending,
      Err(payload) => Poll::Ready(RunOutcome::Panicked(payload)),
    }
  })
  .await
}

fn report_timeout(ctx: &Context, state: &JobState, label: &str, timeout: Duration) {
  ctx.report_error(CoreError::Timeout { component: state.name().map(str::to_owned), phase: label.to_owned(), timeout_ms: Some(timeout.as_millis().min(u128::from(u64::MAX)) as u64) });
}

fn report_and_record_failure(clock: &VirtualClock, task_ctx: &Context, state: &JobState, label: &str, started_at: Instant, outcome: RunOutcome) -> u64 {
  match outcome {
    RunOutcome::Failed(err) => task_ctx.report_error(err),
    RunOutcome::Panicked(payload) => task_ctx.report_error(CoreError::from_panic(payload, label)),
    RunOutcome::TimedOut(d) => report_timeout(task_ctx, state, label, d),
    RunOutcome::Completed | RunOutcome::Cancelled => return 0,
  }
  let now = Instant::now();
  state.record_failure(clock.now_ms_at(now), now.saturating_duration_since(started_at))
}

fn spawn_pending_oneshot(sched: &Arc<Scheduler>, state: Arc<JobState>, ctx: Context, started_at: Instant, fut: TaskFuture) {
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));
  let tracked = ctx.fiber().task(async move {
    let mut exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, completed_normally: false, running_cleared: false };
    let outcome = run_guarded_task_fut(&exit_guard.state, &task_ctx, fut).await;
    match outcome {
      RunOutcome::Completed => {
        exit_guard.state.record_success(started_at.elapsed());
        exit_guard.completed_normally = !exit_guard.state.is_cancelled();
      }
      RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
        let _ = report_and_record_failure(&exit_guard.sched.clock, &task_ctx, &exit_guard.state, "timer after", started_at, outcome);
      }
      RunOutcome::Cancelled => {}
    }
  });
  match tracked {
    Ok(tracked) => {
      sched.runtime.spawn(tracked);
    }
    Err(_) => {
      sched.cancel_running_job(&state, state.id);
    }
  }
}

#[allow(clippy::too_many_arguments)]
async fn repeat_loop<F, Fut, Out>(mut guard: RepeatLoopGuard, ctx: Context, ctrl: Arc<RepeatControl>, mut spec: RepeatSpec, initial_plan: RepeatPlan, mut local_drift_ms: i64, mut task: F)
where
  F: FnMut() -> Fut + Send + 'static,
  Fut: Future<Output = Out> + Send + 'static,
  Out: IntoRunOutcome + Send + 'static,
{
  let sched = Arc::clone(&guard.sched);
  let state = Arc::clone(&guard.state);
  let shard_idx = shard_index_from_id(state.id);
  let shard = &sched.shards[shard_idx];

  let mut chunk_deadline = initial_plan.chunk_deadline;
  let mut extra_remaining = initial_plan.extra_remaining;
  let mut logical_deadline = initial_plan.logical_deadline;
  let mut local_epoch = 0u64;
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let mut ctrl_notified = pin!(ctrl.notify.notified());
  ctrl_notified.as_mut().enable();
  let mut aborted = pin!(state.signal.aborted());

  loop {
    if state.is_cancelled() || !is_context_live(&ctx) {
      guard.cancelled = true;
      return;
    }
    if shard.draining.load(Ordering::Acquire) {
      return;
    }

    // Sync any control changes (pause, resume, reschedule, trigger) under shard lock.
    let mut is_manual_trigger = false;
    let cur_epoch = ctrl.epoch.load(Ordering::Acquire);
    if cur_epoch != local_epoch {
      let mut sync_evicted = None;
      let should_exit = {
        let mut inner = lock(&shard.inner);
        let Some((slot, job)) = inner.get_mut_by_id(state.id) else {
          return;
        };
        local_epoch = ctrl.epoch.load(Ordering::Acquire);
        if job.state.is_cancelled() || !is_context_live(&job.ctx) {
          guard.cancelled = true;
          sync_evicted = inner.cancel_and_evict_slot(slot, shard).map(|(ev, _)| ev);
          true
        } else if shard.draining.load(Ordering::Acquire) {
          sync_evicted = inner.cancel_and_evict_slot(slot, shard).map(|(ev, _)| ev);
          true
        } else {
          if let JobBody::Repeat(rb) = &job.body {
            spec = rb.spec.clone();
            chunk_deadline = rb.repeat_deadline;
            logical_deadline = rb.logical_deadline;
          }
          extra_remaining = job.remaining;
          if job.trigger_queued {
            job.trigger_queued = false;
            if !job.state.has_reached_max_runs() {
              is_manual_trigger = true;
              let now = Instant::now();
              let now_ms = sched.clock.now_ms_at(now);
              sched.mark_running(&job.state);
              guard.running_cleared = false;
              job.state.record_run(now_ms);
            }
          }
          false
        }
      };
      drop_evicted_one(&sched, sync_evicted);
      if should_exit {
        return;
      }
    }

    if !is_manual_trigger && state.is_paused() {
      let ctrl_fired = std::future::poll_fn(|cx| {
        if ctrl_notified.as_mut().poll(cx).is_ready() {
          Poll::Ready(true)
        } else if aborted.as_mut().poll(cx).is_ready() {
          Poll::Ready(false)
        } else {
          Poll::Pending
        }
      })
      .await;
      if ctrl_fired {
        ctrl_notified.set(ctrl.notify.notified());
        ctrl_notified.as_mut().enable();
      }
      continue;
    }

    let mut due_deadline = None;
    let mut cron_target_ms = None;
    let mut started_at_opt = None;

    if !is_manual_trigger {
      let mut now = Instant::now();
      let is_wall_clock = spec.is_wall_clock(state.opts());
      let mut now_ms = if is_wall_clock {
        let (nms, drift) = sched.clock.resync_now_ms_at(now);
        if drift != local_drift_ms {
          local_drift_ms = drift;
          match &spec {
            RepeatSpec::Cron(cs) if cs.next_target_ms != NONE_TS => {
              let delay = if !state.is_within_end_at(nms) { Duration::ZERO } else { Duration::from_millis(cs.next_target_ms.saturating_sub(nms).max(0) as u64) };
              let (dl, rem) = split_sleep_chunk(now, delay);
              chunk_deadline = dl;
              extra_remaining = rem;
              ctrl.set_deadline(&sched.clock, chunk_deadline);
            }
            RepeatSpec::Every { .. } => {
              let opts = state.opts();
              let start_at = opts.and_then(|o| o.start_at_ms);
              let has_end = opts.is_some_and(|o| o.end_at_ms.is_some());
              if has_end && !state.is_within_end_at(nms) {
                let (dl, rem) = split_sleep_chunk(now, Duration::ZERO);
                chunk_deadline = dl;
                extra_remaining = rem;
                logical_deadline = dl;
                ctrl.set_deadline(&sched.clock, chunk_deadline);
              } else if let Some(start) = start_at
                && let Some(target) = load_ts(&state.next_run_ms)
                && (nms < start || target == start)
              {
                let target_ms = target.max(start);
                let delay = Duration::from_millis(target_ms.saturating_sub(nms).max(0) as u64);
                let (dl, rem) = split_sleep_chunk(now, delay);
                chunk_deadline = dl;
                extra_remaining = rem;
                logical_deadline = if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) };
                ctrl.set_deadline(&sched.clock, chunk_deadline);
              } else if has_end {
                let chunk_rem = chunk_deadline.map_or(Duration::ZERO, |dl| dl.saturating_duration_since(now));
                let rem_dl = chunk_rem.saturating_add(extra_remaining);
                let updated_next = delay_to_ms(rem_dl).and_then(|ms| nms.checked_add(ms));
                state.set_next_run_ms(updated_next);
              }
            }
            _ => {}
          }
        }
        nms
      } else {
        sched.clock.now_ms_at(now)
      };

      let Some(dl) = chunk_deadline else {
        if ctrl.epoch.load(Ordering::Acquire) != local_epoch {
          continue;
        }
        let ctrl_fired = std::future::poll_fn(|cx| {
          if ctrl_notified.as_mut().poll(cx).is_ready() {
            Poll::Ready(true)
          } else if aborted.as_mut().poll(cx).is_ready() {
            Poll::Ready(false)
          } else {
            Poll::Pending
          }
        })
        .await;
        if ctrl_fired {
          ctrl_notified.set(ctrl.notify.notified());
          ctrl_notified.as_mut().enable();
        }
        continue;
      };
      if dl > now {
        let wake_at = if is_wall_clock { now.checked_add(WALL_CLOCK_MAX_SLEEP_CHUNK).map_or(dl, |cap| dl.min(cap)) } else { dl };
        sleep.as_mut().reset(wake_at);
        enum Wake {
          Ctrl,
          Abort,
          Sleep,
        }
        let wake = std::future::poll_fn(|cx| {
          if ctrl_notified.as_mut().poll(cx).is_ready() {
            Poll::Ready(Wake::Ctrl)
          } else if aborted.as_mut().poll(cx).is_ready() {
            Poll::Ready(Wake::Abort)
          } else if sleep.as_mut().poll(cx).is_ready() {
            Poll::Ready(Wake::Sleep)
          } else {
            Poll::Pending
          }
        })
        .await;
        match wake {
          Wake::Ctrl => {
            ctrl_notified.set(ctrl.notify.notified());
            ctrl_notified.as_mut().enable();
            continue;
          }
          Wake::Abort => {
            guard.cancelled = true;
            return;
          }
          Wake::Sleep => {
            now = Instant::now();
            if is_wall_clock {
              continue;
            }
            if dl > now || state.is_paused() || ctrl.epoch.load(Ordering::Acquire) != local_epoch {
              continue;
            }
            now_ms = sched.clock.now_ms_at(now);
          }
        }
      }

      if state.is_cancelled() || !is_context_live(&ctx) {
        guard.cancelled = true;
        return;
      }
      if shard.draining.load(Ordering::Acquire) {
        return;
      }
      if ctrl.epoch.load(Ordering::Acquire) != local_epoch {
        continue;
      }

      if !extra_remaining.is_zero() {
        let (dl, rem) = split_sleep_chunk(now, extra_remaining);
        chunk_deadline = dl;
        extra_remaining = rem;
        ctrl.set_deadline(&sched.clock, chunk_deadline);
        continue;
      }

      if let Some(start) = state.opts().and_then(|o| o.start_at_ms)
        && now_ms < start
      {
        let (dl, rem) = split_sleep_chunk(now, Duration::from_millis((start - now_ms) as u64));
        chunk_deadline = dl;
        extra_remaining = rem;
        ctrl.set_deadline(&sched.clock, chunk_deadline);
        continue;
      }
      if !state.is_within_end_at(now_ms) || state.has_reached_max_runs() {
        return;
      }

      if let RepeatSpec::Cron(ref cs) = spec
        && cs.next_target_ms != NONE_TS
      {
        let rem_ms = cs.next_target_ms.saturating_sub(now_ms);
        if rem_ms > 0 {
          let (dl, rem) = split_sleep_chunk(now, Duration::from_millis(rem_ms as u64));
          chunk_deadline = dl;
          extra_remaining = rem;
          ctrl.set_deadline(&sched.clock, chunk_deadline);
          continue;
        }
        cron_target_ms = Some(cs.next_target_ms);
      }

      due_deadline = logical_deadline.take().or(chunk_deadline);
      sched.mark_running(&state);
      guard.running_cleared = false;
      state.record_run(now_ms);
      started_at_opt = Some(now);
    }

    // Execute the repeating callback inline (zero heap allocations!).
    let started_at = started_at_opt.unwrap_or_else(Instant::now);
    let outcome = if state.is_cancelled() || !is_context_live(&ctx) {
      RunOutcome::Cancelled
    } else {
      match std::panic::catch_unwind(AssertUnwindSafe(&mut task)) {
        Ok(fut) => run_guarded_generic_fut(&state, &ctx, fut).await,
        Err(payload) => RunOutcome::Panicked(payload),
      }
    };

    let disposition = match outcome {
      RunOutcome::Completed => {
        state.record_success(started_at.elapsed());
        (!state.is_cancelled()).then_some(RepeatDisposition::Continue)
      }
      RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
        let streak = report_and_record_failure(&sched.clock, &ctx, &state, spec.label(), started_at, outcome);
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
    };

    let Some(disposition) = disposition else {
      guard.cancelled = true;
      let _ = state.mark_cancelled_with(Some(shard));
      let _ = state.mark_finished_with(Some(shard));
      let _ = guard.clear_running();
      return;
    };

    let now = Instant::now();
    let now_ms = sched.clock.now_ms_at(now);
    let stopping = shard.draining.load(Ordering::Acquire) || matches!(disposition, RepeatDisposition::StopFinished) || state.has_reached_max_runs() || !state.is_within_end_at(now_ms);
    if stopping {
      let _ = state.mark_finished_with(Some(shard));
      let _ = guard.clear_running();
      return;
    }

    // Fast path: no control changes, not paused, normal Continue disposition -> ZERO mutex locks!
    if matches!(disposition, RepeatDisposition::Continue) && ctrl.epoch.load(Ordering::Acquire) == local_epoch && !state.is_paused() && !state.is_cancelled() {
      let next_sched = compute_next_repeat_schedule(&mut spec, &state, now, now_ms, false, due_deadline, cron_target_ms);
      let planned = match next_sched {
        NextSchedule::Delay { delay, logical } => compute_delay_plan(&state, now, now_ms, delay, logical),
        NextSchedule::Cron(cursor) => match &mut spec {
          RepeatSpec::Cron(cs) => compute_cron_plan(&state, cs, now, now_ms, cursor),
          RepeatSpec::Every { .. } => None,
        },
        NextSchedule::Evict => None,
      };
      let Some(plan) = planned else {
        let _ = state.mark_finished_with(Some(shard));
        let _ = guard.clear_running();
        return;
      };
      chunk_deadline = plan.chunk_deadline;
      extra_remaining = plan.extra_remaining;
      logical_deadline = plan.logical_deadline;
      state.set_next_run_ms(plan.target_ms);
      ctrl.set_deadline(&sched.clock, chunk_deadline);

      // Dekker-checked FLAG_RUNNING clear: if pause/reschedule/trigger raced while running, reconcile under shard lock.
      if ctrl.epoch.load(Ordering::Acquire) == local_epoch {
        let prev_flags = guard.clear_running();
        if prev_flags & (FLAG_PAUSED | FLAG_CANCELLED) == 0 && ctrl.epoch.load(Ordering::Acquire) == local_epoch {
          continue;
        }
      }
    }

    // Slow path: Backoff disposition, or pause/reschedule/trigger raced while running.
    let mut ev_opt = None;
    let should_exit = {
      let mut inner = lock(&shard.inner);
      let Some((slot, job)) = inner.get_mut_by_id(state.id) else {
        let _ = guard.clear_running();
        return;
      };
      if job.state.is_cancelled() || !is_context_live(&job.ctx) {
        guard.cancelled = true;
        ev_opt = inner.cancel_and_evict_slot(slot, shard).map(|(ev, _)| ev);
        let _ = guard.clear_running();
        true
      } else if shard.draining.load(Ordering::Acquire) {
        ev_opt = inner.cancel_and_evict_slot(slot, shard).map(|(ev, _)| ev);
        let _ = guard.clear_running();
        true
      } else {
        let was_rescheduled = ctrl.epoch.load(Ordering::Acquire) != local_epoch;
        if let JobBody::Repeat(rb) = &job.body {
          spec = rb.spec.clone();
        }
        let _ = guard.clear_running();
        if job.state.is_paused() {
          if let RepeatDisposition::Backoff(delay) = disposition {
            if let JobBody::Repeat(rb) = &mut job.body
              && let RepeatSpec::Cron(cs) = &mut rb.spec
            {
              cs.next_target_ms = NONE_TS;
            }
            if let RepeatSpec::Cron(cs) = &mut spec {
              cs.next_target_ms = NONE_TS;
            }
            job.remaining = delay;
            job.has_paused_rem = true;
          } else if let JobBody::Repeat(rb) = &job.body
            && let RepeatSpec::Every { period } = rb.spec
          {
            job.remaining = period;
            job.has_paused_rem = true;
          }
          if let JobBody::Repeat(rb) = &mut job.body {
            rb.repeat_deadline = None;
          }
          job.state.set_next_run_ms(None);
          ctrl.set_deadline(&sched.clock, None);
          chunk_deadline = None;
          extra_remaining = Duration::ZERO;
          local_epoch = if job.trigger_queued { ctrl.epoch.load(Ordering::Acquire).wrapping_sub(1) } else { ctrl.epoch.load(Ordering::Acquire) };
          false
        } else {
          let next_sched = if let RepeatDisposition::Backoff(delay) = disposition {
            if let JobBody::Repeat(rb) = &mut job.body
              && let RepeatSpec::Cron(cs) = &mut rb.spec
            {
              cs.next_target_ms = NONE_TS;
            }
            if let RepeatSpec::Cron(cs) = &mut spec {
              cs.next_target_ms = NONE_TS;
            }
            NextSchedule::Delay { delay, logical: now.checked_add(delay) }
          } else {
            compute_next_repeat_schedule(&mut spec, &job.state, now, now_ms, was_rescheduled, due_deadline, cron_target_ms)
          };
          let planned = match next_sched {
            NextSchedule::Delay { delay, logical } => compute_delay_plan(&job.state, now, now_ms, delay, logical),
            NextSchedule::Cron(cursor) => match &mut job.body {
              JobBody::Repeat(rb) => match &mut rb.spec {
                RepeatSpec::Cron(cs) => {
                  let p = compute_cron_plan(&job.state, cs, now, now_ms, cursor);
                  spec = RepeatSpec::Cron(cs.clone());
                  p
                }
                RepeatSpec::Every { .. } => None,
              },
              JobBody::After(_) => None,
            },
            NextSchedule::Evict => None,
          };
          if let Some(plan) = planned {
            if let JobBody::Repeat(rb) = &mut job.body {
              rb.repeat_deadline = plan.chunk_deadline;
              rb.logical_deadline = plan.logical_deadline;
            }
            job.remaining = plan.extra_remaining;
            job.has_paused_rem = false;
            job.state.set_next_run_ms(plan.target_ms);
            ctrl.set_deadline(&sched.clock, plan.chunk_deadline);
            chunk_deadline = plan.chunk_deadline;
            extra_remaining = plan.extra_remaining;
            logical_deadline = plan.logical_deadline;
            local_epoch = if job.trigger_queued { ctrl.epoch.load(Ordering::Acquire).wrapping_sub(1) } else { ctrl.epoch.load(Ordering::Acquire) };
            false
          } else {
            let _ = job.state.mark_finished_with(Some(shard));
            ev_opt = inner.evict_slot(slot, shard).map(|(ev, _)| ev);
            true
          }
        }
      }
    };
    drop_evicted_one(&sched, ev_opt);
    if should_exit {
      return;
    }
  }
}

async fn driver_loop(mut guard: DriverDropGuard) {
  let sched = Arc::clone(&guard.sched);
  let shard_idx = guard.shard_idx;
  let shard = &sched.shards[shard_idx];
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let mut dispatches = Vec::new();
  let mut evicted_batch = Vec::new();
  let mut pending_ids = Vec::new();
  let mut inline_completed_ids = Vec::new();

  loop {
    let mut notified = pin!(shard.notify.notified());
    notified.as_mut().enable();

    pending_ids.clear();
    shard.take_pending_evictions(&mut pending_ids);
    if !inline_completed_ids.is_empty() {
      pending_ids.append(&mut inline_completed_ids);
    }

    let (next_deadline, sleep_anchor, has_wall_clock) = {
      let mut inner = lock(&shard.inner);
      if !pending_ids.is_empty() {
        inner.evict_ids(&pending_ids, shard, &mut evicted_batch);
      }
      let now = Instant::now();
      let (now_ms, drift_ms) = sched.clock.resync_now_ms_at(now);
      if drift_ms != inner.applied_drift_ms {
        inner.applied_drift_ms = drift_ms;
        inner.realign_wall_clock_jobs(&sched.clock, now, now_ms);
      }

      let next = if shard.draining.load(Ordering::Acquire) {
        inner.immediate_triggers.clear();
        None
      } else {
        while let Some(job_id) = inner.immediate_triggers.pop_front() {
          if let Some((slot, job)) = inner.get_mut_by_id(job_id)
            && job.trigger_queued
          {
            job.trigger_queued = false;
            let (d, ev) = prepare_after_dispatch_slot(&mut inner, shard, &sched, slot, now, now_ms, true);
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
              evicted_batch.extend(inner.cancel_and_evict_slot(slot, shard).map(|(ev, _)| ev));
            } else if flags & FLAG_PAUSED != 0 {
              let _ = inner.heap_pop();
            } else if top_deadline > now {
              next = Some(top_deadline);
              break;
            } else {
              let _ = inner.heap_pop();
              if flags & FLAG_RUNNING == 0 {
                let (d, ev) = prepare_after_dispatch_slot(&mut inner, shard, &sched, slot, now, now_ms, false);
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

      inner.driver_notified = false;
      (next, now, inner.wall_clock_after_jobs > 0)
    };

    drop_evicted_vec(&sched, std::mem::take(&mut evicted_batch));

    // Poll ready one-shot callbacks inline on the reusable shard driver; spawn tracked tasks only for Pending futures.
    for OneshotDispatch { state, ctx, mut fut } in dispatches.drain(..) {
      let started_at = Instant::now();
      if state.is_cancelled() || !is_context_live(&ctx) {
        if !state.finish_oneshot(false, shard, &sched) {
          inline_completed_ids.push(state.id);
        }
        drop(fut);
        continue;
      }
      let first_poll = std::future::poll_fn(|cx| Poll::Ready(std::panic::catch_unwind(AssertUnwindSafe(|| fut.poll_outcome(cx))))).await;
      match first_poll {
        Ok(Poll::Ready(outcome)) => {
          let completed_normally = match outcome {
            RunOutcome::Completed => {
              state.record_success(started_at.elapsed());
              !state.is_cancelled()
            }
            RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
              let _ = report_and_record_failure(&sched.clock, &ctx, &state, "timer after", started_at, outcome);
              false
            }
            RunOutcome::Cancelled => false,
          };
          if !state.finish_oneshot(completed_normally, shard, &sched) {
            inline_completed_ids.push(state.id);
          }
          drop(fut);
        }
        Err(payload) => {
          let _ = report_and_record_failure(&sched.clock, &ctx, &state, "timer after", started_at, RunOutcome::Panicked(payload));
          if !state.finish_oneshot(false, shard, &sched) {
            inline_completed_ids.push(state.id);
          }
          drop(fut);
        }
        Ok(Poll::Pending) => {
          spawn_pending_oneshot(&sched, state, ctx, started_at, fut);
        }
      }
    }

    if !inline_completed_ids.is_empty() && (next_deadline.is_none() || inline_completed_ids.len() >= PENDING_EVICT_WAKE_THRESHOLD) {
      continue;
    }

    match next_deadline {
      Some(deadline) => {
        let wake_at = if has_wall_clock { sleep_anchor.checked_add(WALL_CLOCK_MAX_SLEEP_CHUNK).map_or(deadline, |cap| deadline.min(cap)) } else { deadline };
        sleep.as_mut().reset(wake_at);
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
      }
      None => {
        if shard.has_pending_evictions() || !inline_completed_ids.is_empty() {
          continue;
        }
        let exited = {
          let mut inner = lock(&shard.inner);
          if !inner.needs_driver() && !shard.has_pending_evictions() {
            DriverDropGuard::release_locked(&sched, &mut inner, guard.driver_gen);
            guard.disarmed = true;
            true
          } else {
            inner.driver_notified = false;
            false
          }
        };
        if exited {
          sched.prune_if_idle();
          return;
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
fn collect_active_list_into(out: &mut Vec<TimerHandle>, slots: &[Slot], mut cur: u32, next_of: impl Fn(&JobRecord) -> u32) {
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

/// Stateless `"std:timer"` service delegating to a fiber-sharded per-runtime Tokio timer scheduler.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  /// Runs `task` once after `delay` scoped to `ctx`, cancelling automatically if `ctx`'s fiber disposes first.
  pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
    schedule_after_job(ctx, TaskFuture::Infallible(Box::pin(task)), delay, None).unwrap_or(TimerHandle(None))
  }

  /// Runs `task` repeatedly every `period` scoped to `ctx` with non-overlapping `MissedTickBehavior::Delay`.
  pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle {
    let period = period.max(MIN_INTERVAL);
    schedule_repeat_job(ctx, RepeatSpec::Every { period }, None, task).unwrap_or(TimerHandle(None))
  }

  /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new(CronJobState { schedule, next_target_ms: NONE_TS })), None, task).unwrap_or(TimerHandle(None))
  }

  /// Schedules a timer job with explicit [`TimerSchedule`] and [`JobOptions`] (name, `max_runs`, `start_at_ms`, `end_at_ms`).
  pub fn schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, mut task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_after_job(ctx, TaskFuture::Infallible(Box::pin(async move { task().await })), delay, extra),
      TimerSchedule::Every(period) => schedule_repeat_job(ctx, RepeatSpec::Every { period: period.max(MIN_INTERVAL) }, extra, task),
      TimerSchedule::Cron(cron) => {
        let cron = apply_cron_options(cron, extra.as_deref())?;
        schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS })), extra, task)
      }
    }
  }

  /// Schedules a fallible timer job returning `Result<(), E>` with explicit [`TimerSchedule`] and [`JobOptions`].
  pub fn try_schedule_in<F, Fut, E>(&self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, mut task: F) -> Result<TimerHandle, ScheduleError>
  where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: Into<CoreError> + Send + 'static,
  {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_after_job(ctx, TaskFuture::Fallible(Box::pin(async move { task().await.map_err(Into::into) })), delay, extra),
      TimerSchedule::Every(period) => schedule_repeat_job(ctx, RepeatSpec::Every { period: period.max(MIN_INTERVAL) }, extra, task),
      TimerSchedule::Cron(cron) => {
        let cron = apply_cron_options(cron, extra.as_deref())?;
        schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS })), extra, task)
      }
    }
  }

  /// Looks up an active timer job by its [`TimerHandle::id`] on the current Tokio runtime.
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    (id != 0).then(current_scheduler).flatten().and_then(|s| lock(&s.shard_for_id(id).inner).get_by_id(id).and_then(|(_, j)| active_handle(j)))
  }

  /// Looks up an active timer job by its unique name on the current Tokio runtime in O(1) time.
  pub fn job_by_name(&self, name: &str) -> Option<TimerHandle> {
    let sched = current_scheduler()?;
    let id = lock(&sched.by_name).get(name).copied()?;
    lock(&sched.shard_for_id(id).inner).get_by_id(id).and_then(|(_, j)| active_handle(j))
  }

  /// Returns `true` if an active timer job with the given name exists on the current Tokio runtime.
  pub fn has_job(&self, name: &str) -> bool {
    self.job_by_name(name).is_some()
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
    let est = s.total_active_count();
    let mut out = Vec::with_capacity(est);
    let mut shards_matched = 0usize;
    let mut mask = s.used_shards.load(Ordering::Acquire);
    while mask != 0 {
      let shard_idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      let shard = &s.shards[shard_idx];
      if shard.live_slots.load(Ordering::Acquire) == 0 && !shard.has_pending_evictions() {
        continue;
      }
      let before = out.len();
      s.run_drained_shard(shard_idx, |_, inner| {
        collect_active_list_into(&mut out, &inner.slots, inner.active_head, |j| j.active_next);
        ((), (), None, false)
      });
      if out.len() > before {
        shards_matched += 1;
      }
    }
    finalize_job_list(out, shards_matched)
  }

  /// Lists all active timer jobs scoped to `ctx`'s fiber on the current Tokio runtime, sorted by job ID.
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else { return Vec::new() };
    let fk = fiber_key_of(ctx.fiber(), ctx);
    let mut out = Vec::new();
    let mut shards_matched = 0usize;
    let mut mask = sched.used_shards.load(Ordering::Acquire);
    while mask != 0 {
      let shard_idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      let shard = &sched.shards[shard_idx];
      if shard.live_slots.load(Ordering::Acquire) == 0 {
        continue;
      }
      let inner = lock(&shard.inner);
      if let Some(entry) = inner.fibers.get(&fk) {
        let before = out.len();
        out.reserve(entry.len);
        collect_active_list_into(&mut out, &inner.slots, entry.head, |j| j.fiber_next);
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
    let mut mask = sched.used_shards.load(Ordering::Acquire);
    while mask != 0 {
      let shard_idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      let shard = &sched.shards[shard_idx];
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let inner = lock(&shard.inner);
      if let Some(entry) = inner.groups.get(group) {
        let before = out.len();
        out.reserve(entry.len);
        collect_active_list_into(&mut out, &inner.slots, entry.head, |j| j.group_next);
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
    let Some(sched) = current_scheduler() else { return 0 };
    let mut names = FastSet::default();
    for shard in &sched.shards {
      if shard.group_count.load(Ordering::Acquire) == 0 {
        continue;
      }
      let inner = lock(&shard.inner);
      for k in inner.groups.keys() {
        names.insert(Arc::clone(k));
      }
    }
    names.len()
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
