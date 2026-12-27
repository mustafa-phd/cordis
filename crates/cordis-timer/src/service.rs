use crate::CronSchedule;
#[cfg(feature = "cron-tz")]
use crate::{CronTimeZone, DstPolicy};
use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, FastMap, FastSet, FiberState, Service};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::collections::hash_map::Entry;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::Duration;
use tokio::runtime::{Handle as RuntimeHandle, Id as RuntimeId};
use tokio::sync::Notify;
use tokio::time::Instant;
type FiberKey = (u64, u64);
type FiberSubCell = Arc<OnceLock<AbortSubscription>>;
struct FiberMeta {
  shard_mask: AtomicU32,
  sub: FiberSubCell,
}
type EvictedJob = (JobRecord, Option<Arc<FiberMeta>>);
const LIST_ACTIVE: usize = 0;
const LIST_FIBER: usize = 1;
const LIST_GROUP: usize = 2;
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
const FLAG_STOPPED: u8 = 64;
const FLAG_REMOVAL_EMITTED: u8 = 128;
const NONE_TS: i64 = i64::MIN;
const NONE_DEADLINE_NS: u64 = u64::MAX;
const SLOT_BITS: u32 = 24;
const SLOT_MASK: u64 = (1u64 << SLOT_BITS) - 1;
const SHARD_BITS: u32 = 5;
const SHARD_COUNT: usize = 1 << SHARD_BITS;
const SHARD_MASK: usize = SHARD_COUNT - 1;
const SHARD_MASK_U64: u64 = SHARD_MASK as u64;
const SEQ_SHIFT: u32 = SLOT_BITS + SHARD_BITS;
const SEQ_BATCH_SIZE: u64 = 256;
const NONE_SLOT: u32 = u32::MAX;
const PENDING_EVICT_WAKE_THRESHOLD: usize = 256;
static NEXT_SHARD_IDX: AtomicUsize = AtomicUsize::new(0);
#[repr(align(64))]
struct AlignedSeq(AtomicU64);
static NEXT_JOB_SEQ: AlignedSeq = AlignedSeq(AtomicU64::new(1));
static SCHEDULERS: LazyLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = LazyLock::new(|| Mutex::new(FastMap::default()));
thread_local! {
  static THREAD_SHARD_IDX: Cell<usize> = Cell::new(NEXT_SHARD_IDX.fetch_add(1, Ordering::Relaxed) & SHARD_MASK);
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Arc<Scheduler>)>> = const { RefCell::new(None) };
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
const fn shard_index_from_id(id: u64) -> usize {
  ((id >> SLOT_BITS) & SHARD_MASK_U64) as usize
}
/// Kind of scheduled timer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TimerKind {
  After = 0,
  Every = 1,
  Cron = 2,
}
impl TimerKind {
  const fn from_u8(v: u8) -> Self {
    [Self::After, Self::Every, Self::Cron][if v <= 2 { v as usize } else { 0 }]
  }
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
macro_rules! job_option_setters {
  ($( $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $( pub fn $fn_name(mut self, value: $ty) -> Self { self.$field = Some(value); self } )*
  };
  (into $( $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $( pub fn $fn_name(mut self, value: impl Into<$ty>) -> Self { self.$field = Some(value.into()); self } )*
  };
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
}
impl JobOptions {
  pub fn new() -> Self {
    Self::default()
  }
  job_option_setters!(into with_name => name: String, with_group => group: String);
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
  );
  #[cfg(feature = "cron-tz")]
  job_option_setters!(with_timezone => timezone: CronTimeZone, with_dst_policy => dst_policy: DstPolicy);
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
impl TimerRemovalReason {
  const ALL: [Self; 6] = [Self::Completed, Self::Cancelled, Self::FiberDisposed, Self::MaxRuns, Self::FailureStopped, Self::Drained];
  const fn from_u8(v: u8) -> Option<Self> {
    if v >= 1 && v <= 6 { Some(Self::ALL[(v - 1) as usize]) } else { None }
  }
}
macro_rules! timer_payload {
  ($(#[$m:meta])* $name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
    $(#[$m])*
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct $name { pub job_id: u64, pub name: Option<Arc<str>>, pub group: Option<Arc<str>>, pub kind: TimerKind, pub timestamp_ms: i64, $(pub $field: $ty,)* }
    impl $name {
      fn new(s: &JobState, timestamp_ms: i64, $($field: $ty),*) -> Self {
        Self { job_id: s.id, name: s.name_arc(), group: s.group_arc(), kind: s.kind(), timestamp_ms, $($field),* }
      }
    }
  };
}
timer_payload!(
  /// Payload emitted by [`TimerStartedEvent`] when a timer job begins executing a run.
  TimerStartedPayload { run_number: u64, is_manual_trigger: bool }
);
timer_payload!(
  /// Payload emitted by [`TimerCompletedEvent`] when a timer job run completes successfully.
  TimerCompletedPayload { run_number: u64, duration: Duration }
);
timer_payload!(
  /// Payload emitted by [`TimerFailedEvent`] when a timer job run fails with an error, panic, or timeout.
  TimerFailedPayload { run_number: u64, duration: Duration, consecutive_failures: u64, reason: TimerFailureReason }
);
timer_payload!(
  /// Payload emitted by [`TimerRemovedEvent`] when a timer job reaches a terminal state and leaves the scheduler.
  TimerRemovedPayload { runs: u64, reason: TimerRemovalReason }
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
  ret_if!(state.flags.fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel) & FLAG_REMOVAL_EMITTED != 0);
  let reason = TimerRemovalReason::from_u8(state.removal_reason.load(Ordering::Acquire)).unwrap_or_else(|| match () {
    _ if state.signal.is_aborted() => TimerRemovalReason::FiberDisposed,
    _ if state.has_flag(FLAG_CANCELLED) => TimerRemovalReason::Cancelled,
    _ if state.has_reached_max_runs() => TimerRemovalReason::MaxRuns,
    _ => TimerRemovalReason::Completed,
  });
  let _ = ctx.emit_with::<TimerRemovedEvent>(|| {
    let ts =
      sched_opt.map(|s| s.clock.now_ms_at(s.now_on_runtime())).or_else(|| shard_opt.and_then(|sh| sh.now_and_ms_on_runtime().map(|(_, ms)| ms))).unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
    TimerRemovedPayload::new(state, ts, state.runs(), reason)
  });
}
macro_rules! ctx_getters {
  ($( $(#[$m:meta])* $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $( $(#[$m])* pub fn $fn_name(&self) -> $ty { self.inner.$field } )*
  };
  (expr $( $(#[$m:meta])* $fn_name:ident(&$self:ident) -> $ty:ty => $body:expr ),* $(,)?) => {
    $( $(#[$m])* pub fn $fn_name(&$self) -> $ty { $body } )*
  };
}
struct JobContextInner {
  job_id: u64,
  name: Option<Arc<str>>,
  run_number: u64,
  scheduled_fire_time_ms: i64,
  fire_time_ms: i64,
  is_manual_trigger: bool,
  deadline: Option<Instant>,
  cancelled: AtomicBool,
  notify: Notify,
}
/// Execution context passed to context-aware scheduled timer jobs.
#[derive(Clone)]
pub struct JobContext {
  inner: Arc<JobContextInner>,
}
impl fmt::Debug for JobContext {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let i = &self.inner;
    f.debug_struct("JobContext")
      .field("job_id", &i.job_id)
      .field("name", &self.name())
      .field("run_number", &i.run_number)
      .field("scheduled_fire_time_ms", &i.scheduled_fire_time_ms)
      .field("fire_time_ms", &i.fire_time_ms)
      .field("is_manual_trigger", &i.is_manual_trigger)
      .field("deadline", &i.deadline)
      .field("cancelled", &self.is_cancelled())
      .finish()
  }
}
impl JobContext {
  fn new(s: &JobState, run_number: u64, scheduled_fire_time_ms: i64, fire_time_ms: i64, is_manual_trigger: bool, deadline: Option<Instant>) -> Self {
    Self {
      inner: Arc::new(JobContextInner {
        job_id: s.id,
        name: s.name_arc(),
        run_number,
        scheduled_fire_time_ms,
        fire_time_ms,
        is_manual_trigger,
        deadline,
        cancelled: AtomicBool::new(false),
        notify: Notify::new(),
      }),
    }
  }
  fn cancel(&self) {
    (!self.inner.cancelled.swap(true, Ordering::AcqRel)).then(|| self.inner.notify.notify_waiters());
  }
  ctx_getters!(
    /// Returns the unique timer job ID.
    job_id => job_id: u64,
    /// Returns the 1-based execution number for this run.
    run_number => run_number: u64,
    /// Returns the scheduled wall-clock fire timestamp in Unix milliseconds.
    scheduled_fire_time_ms => scheduled_fire_time_ms: i64,
    /// Returns the actual wall-clock fire timestamp in Unix milliseconds.
    fire_time_ms => fire_time_ms: i64,
    /// Returns `true` when this run was initiated by [`TimerHandle::trigger`].
    is_manual_trigger => is_manual_trigger: bool,
    /// Returns the monotonic timeout deadline for this run, if `run_timeout` is configured.
    deadline => deadline: Option<Instant>,
  );
  ctx_getters!(
    expr
    /// Returns the optional name assigned to this timer job.
    name(&self) -> Option<&str> => self.inner.name.as_deref(),
    /// Returns `true` once cooperative cancellation has been requested for this run.
    is_cancelled(&self) -> bool => self.inner.cancelled.load(Ordering::Acquire),
  );
  /// Resolves immediately once this run has been cooperatively cancelled by cancel, timeout, preemption, disposal, or drain.
  pub async fn cancelled(&self) {
    while !self.is_cancelled() {
      let mut notified = pin!(self.inner.notify.notified());
      notified.as_mut().enable();
      ret_if!(self.is_cancelled());
      notified.await;
    }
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
  fn now_ms_impl(&self, now: Instant, force: bool) -> (i64, i64) {
    let d = now.saturating_duration_since(self.tokio_start);
    let tokio_ms = d.as_secs().saturating_mul(1_000).saturating_add(u64::from(d.subsec_nanos().div_ceil(1_000_000)));
    let drift = if force || {
      let last = self.last_sync_tokio_ms.load(Ordering::Relaxed);
      tokio_ms.saturating_sub(last) >= CLOCK_RESYNC_THROTTLE_MS && self.last_sync_tokio_ms.compare_exchange(last, tokio_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    } {
      force.then(|| self.last_sync_tokio_ms.store(tokio_ms, Ordering::Relaxed));
      let sys_ms = (cordis_core::now_epoch_ms() as i64).saturating_add(self.test_wall_offset_ms.load(Ordering::Acquire));
      let measured = sys_ms.saturating_sub(self.epoch_start_ms).saturating_sub(i64::try_from(self.std_start.elapsed().as_millis()).unwrap_or(i64::MAX));
      let prev = self.drift_ms.load(Ordering::Acquire);
      if measured.saturating_sub(prev).abs() >= CLOCK_DRIFT_DEADBAND_MS {
        self.drift_ms.store(measured, Ordering::Release);
        measured
      } else {
        prev
      }
    } else {
      self.drift_ms.load(Ordering::Acquire)
    };
    (self.epoch_start_ms.saturating_add(i64::try_from(tokio_ms).unwrap_or(i64::MAX)).saturating_add(drift), drift)
  }
  fn now_ms_at(&self, now: Instant) -> i64 {
    self.now_ms_impl(now, false).0
  }
  fn resync_now_ms_at(&self, now: Instant) -> (i64, i64) {
    self.now_ms_impl(now, true)
  }
}
#[derive(Debug)]
struct JobExtra {
  name: Option<Arc<str>>,
  group: Option<Arc<str>>,
  opts: JobOptions,
}
struct RepeatControl {
  notify: Notify,
  epoch: AtomicU64,
  deadline_ns: AtomicU64,
  in_flight: AtomicUsize,
}
impl RepeatControl {
  fn signal_change(&self) {
    self.epoch.fetch_add(1, Ordering::AcqRel);
    self.notify.notify_one();
  }
  fn set_deadline(&self, clock: &VirtualClock, deadline: Option<Instant>) {
    let enc = deadline.and_then(|d| u64::try_from(d.saturating_duration_since(clock.tokio_start).as_nanos()).ok()).filter(|&v| v != NONE_DEADLINE_NS).unwrap_or(NONE_DEADLINE_NS);
    self.deadline_ns.store(enc, Ordering::Release);
  }
  fn load_deadline(&self, clock: &VirtualClock) -> Option<Instant> {
    let enc = self.deadline_ns.load(Ordering::Acquire);
    (enc != NONE_DEADLINE_NS).then(|| clock.tokio_start.checked_add(Duration::from_nanos(enc))).flatten()
  }
}
#[derive(Debug)]
struct JobState {
  id: u64,
  fiber_key: FiberKey,
  extra: Option<Box<JobExtra>>,
  kind: AtomicU8,
  flags: AtomicU8,
  removal_reason: AtomicU8,
  next_run_ms: AtomicI64,
  previous_run_ms: AtomicI64,
  runs: AtomicU64,
  error_count: AtomicU64,
  consecutive_failures: AtomicU64,
  last_error_at_ms: AtomicI64,
  last_run_duration_ms: AtomicI64,
  notify: OnceLock<Box<Notify>>,
  signal: AbortSignal,
  shard: Weak<Shard>,
}
macro_rules! state_getters {
  ($( $fn_name:ident ( &$self:ident $(, $arg:ident : $aty:ty)* ) -> $ret:ty => $body:expr ),* $(,)?) => {
    $( #[inline] fn $fn_name(&$self $(, $arg : $aty)*) -> $ret { $body } )*
  };
}
impl JobState {
  fn new(id: u64, fiber_key: FiberKey, kind: TimerKind, extra: Option<Box<JobExtra>>, signal: AbortSignal, shard: &Arc<Shard>) -> Self {
    Self {
      id,
      fiber_key,
      extra,
      kind: AtomicU8::new(kind as u8),
      flags: AtomicU8::new(FLAG_COUNTED),
      removal_reason: AtomicU8::new(0),
      next_run_ms: AtomicI64::new(NONE_TS),
      previous_run_ms: AtomicI64::new(NONE_TS),
      runs: AtomicU64::new(0),
      error_count: AtomicU64::new(0),
      consecutive_failures: AtomicU64::new(0),
      last_error_at_ms: AtomicI64::new(NONE_TS),
      last_run_duration_ms: AtomicI64::new(NONE_TS),
      notify: OnceLock::new(),
      signal,
      shard: Arc::downgrade(shard),
    }
  }
  state_getters!(
    name(&self) -> Option<&str> => self.extra.as_deref().and_then(|e| e.name.as_deref()),
    group(&self) -> Option<&str> => self.extra.as_deref().and_then(|e| e.group.as_deref()),
    name_arc(&self) -> Option<Arc<str>> => self.extra.as_deref().and_then(|e| e.name.clone()),
    group_arc(&self) -> Option<Arc<str>> => self.extra.as_deref().and_then(|e| e.group.clone()),
    opts(&self) -> Option<&JobOptions> => self.extra.as_deref().map(|e| &e.opts),
    overlap_policy(&self) -> OverlapPolicy => self.opts().and_then(|o| o.overlap).unwrap_or_default(),
    kind(&self) -> TimerKind => TimerKind::from_u8(self.kind.load(Ordering::Acquire)),
    has_reached_max_runs(&self) -> bool => self.opts().and_then(|o| o.max_runs).is_some_and(|max| self.runs() >= max),
    is_within_end_at(&self, ts_ms: i64) -> bool => self.opts().and_then(|o| o.end_at_ms).is_none_or(|end| ts_ms <= end),
    has_flag(&self, mask: u8) -> bool => self.flags.load(Ordering::Acquire) & mask != 0,
    is_active(&self) -> bool => !self.has_flag(FLAG_CANCELLED | FLAG_FINISHED) && !self.signal.is_aborted(),
    is_paused(&self) -> bool => self.has_flag(FLAG_PAUSED) && self.is_active(),
    runs(&self) -> u64 => self.runs.load(Ordering::Acquire),
    cancel_grace_period(&self) -> Option<Duration> => self.opts().and_then(|o| o.cancel_grace_period),
    defers_schedule_while_running(&self, flags: u8) -> bool => flags & FLAG_RUNNING != 0 && self.overlap_policy() != OverlapPolicy::AllowAll,
    set_removal_reason(&self, reason: TimerRemovalReason) -> () => { let _ = self.removal_reason.compare_exchange(0, reason as u8, Ordering::AcqRel, Ordering::Acquire); },
    suppress_removal_event(&self) -> () => { self.flags.fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel); },
    set_next_run_ms(&self, ts: Option<i64>) -> () => self.next_run_ms.store(ts.unwrap_or(NONE_TS), Ordering::Release),
    is_cancelled(&self) -> bool => { let f = self.flags.load(Ordering::Acquire); (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted()) },
    next_run_ms(&self) -> Option<i64> => (self.is_active() && !self.is_paused() && !self.has_flag(FLAG_STOPPED) && !self.has_reached_max_runs()).then(|| self.next_run_ms.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS && self.is_within_end_at(ts)),
    record_run(&self, ts_ms: i64) -> u64 => { self.previous_run_ms.store(ts_ms, Ordering::Release); let next = self.runs.load(Ordering::Relaxed).wrapping_add(1); self.runs.store(next, Ordering::Release); next },
  );
  fn wake_cancel_waiters(&self, prev: u8) {
    if prev & FLAG_RUNNING != 0 {
      fence(Ordering::SeqCst);
      self.notify.get().inspect(|n| n.notify_waiters());
    }
  }
  fn uncount_if_needed(&self, prev: u8, shard: Option<&Shard>) {
    ret_if!(prev & FLAG_COUNTED == 0);
    let _ = shard.map(|s| s.active_count.fetch_sub(1, Ordering::AcqRel)).or_else(|| self.shard.upgrade().map(|s| s.active_count.fetch_sub(1, Ordering::AcqRel)));
  }
  fn transition_flags(&self, set_mask: u8, clear_mask: u8) -> u8 {
    self
      .flags
      .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        let next = (cur | set_mask) & !clear_mask;
        (next != cur).then_some(next)
      })
      .unwrap_or_else(|cur| cur)
  }
  fn finish_oneshot(&self, completed_normally: bool, shard: &Shard, sched: &Scheduler) -> bool {
    let prev = self.transition_flags(if completed_normally { FLAG_FINISHED } else { FLAG_FINISHED | FLAG_CANCELLED }, FLAG_RUNNING | FLAG_COUNTED);
    self.uncount_if_needed(prev, Some(shard));
    if prev & FLAG_RUNNING != 0 && sched.running_count.fetch_sub(1, Ordering::AcqRel) == 1 {
      sched.idle_notify.notify_waiters();
    }
    if !completed_normally && prev & FLAG_CANCELLED == 0 {
      self.wake_cancel_waiters(prev);
    }
    prev & FLAG_EVICTED != 0
  }
  fn mark_terminal(&self, set_mask: u8, shard: Option<&Shard>) -> (bool, bool) {
    let prev = self.transition_flags(set_mask, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, shard);
    let newly_cancelled = set_mask & FLAG_CANCELLED != 0 && prev & FLAG_CANCELLED == 0;
    newly_cancelled.then(|| self.wake_cancel_waiters(prev));
    (newly_cancelled, prev & FLAG_EVICTED != 0)
  }
}
macro_rules! handle_getters {
  (opt $( $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $( pub fn $fn_name(&self) -> Option<$ty> { self.0.as_deref().and_then(JobState::opts).and_then(|o| o.$field) } )*
  };
  (state $( $fn_name:ident -> $ret:ty : |$s:ident| $body:expr ),* $(,)?) => {
    $( pub fn $fn_name(&self) -> $ret { let $s = self.0.as_deref(); $body } )*
  };
  (shard $( $fn_name:ident => $method:path ),* $(,)?) => {
    $( pub fn $fn_name(&self) -> bool { self.0.as_deref().is_some_and(|s| s.shard.upgrade().is_some_and(|sh| $method(&sh, s.id))) } )*
  };
}
/// Cancellable, controllable handle returned by timer scheduling methods.
#[derive(Debug, Clone)]
pub struct TimerHandle(Option<Arc<JobState>>);
impl TimerHandle {
  handle_getters!(
    opt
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
  );
  #[cfg(feature = "cron-tz")]
  handle_getters!(opt timezone => timezone: CronTimeZone, dst_policy => dst_policy: DstPolicy);
  handle_getters!(
    state
    id -> u64: |s| s.map_or(0, |s| s.id),
    name -> Option<&str>: |s| s.and_then(JobState::name),
    group -> Option<&str>: |s| s.and_then(JobState::group),
    kind -> Option<TimerKind>: |s| s.map(JobState::kind),
    is_cancelled -> bool: |s| s.is_none_or(JobState::is_cancelled),
    is_active -> bool: |s| s.is_some_and(JobState::is_active),
    is_paused -> bool: |s| s.is_some_and(JobState::is_paused),
    is_running -> bool: |s| s.is_some_and(|s| s.has_flag(FLAG_RUNNING)),
    next_run -> Option<i64>: |s| s.and_then(JobState::next_run_ms),
    previous_run -> Option<i64>: |s| s.and_then(|s| load_ts(&s.previous_run_ms)),
    runs -> u64: |s| s.map_or(0, JobState::runs),
    error_count -> u64: |s| s.map_or(0, |s| s.error_count.load(Ordering::Acquire)),
    consecutive_failures -> u64: |s| s.map_or(0, |s| s.consecutive_failures.load(Ordering::Acquire)),
    last_error_at -> Option<i64>: |s| s.and_then(|s| load_ts(&s.last_error_at_ms)),
    last_run_duration -> Option<Duration>: |s| s.and_then(|s| load_ts(&s.last_run_duration_ms)).map(|ms| Duration::from_millis(ms as u64)),
  );
  handle_getters!(shard pause => Shard::pause_job, resume => Shard::resume_job, trigger => Shard::trigger_job);
  pub fn dispose(&self) {
    self.cancel();
  }
  /// Updates this active timer's schedule in place while preserving its ID, name, and run counter.
  #[inline]
  pub fn reschedule(&self, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let s = self.0.as_deref().ok_or(ScheduleError::UnsupportedReschedule)?;
    s.shard.upgrade().ok_or(ScheduleError::UnsupportedReschedule)?.reschedule_job(None, s.id, schedule, false).map(|_| ())
  }
  /// Cancels the scheduled timer immediately.
  pub fn cancel(&self) {
    let Some(s) = self.0.as_deref() else { return };
    s.set_removal_reason(TimerRemovalReason::Cancelled);
    if s.has_flag(FLAG_EVICTED) {
      let _ = s.mark_terminal(FLAG_CANCELLED, None);
      return;
    }
    let shard = s.shard.upgrade();
    let (changed, evicted) = s.mark_terminal(FLAG_CANCELLED, shard.as_deref());
    if !evicted && let Some(shard) = shard {
      shard.remove_job_fast(s.id, changed);
    }
  }
  /// Returns up to `count` upcoming scheduled run timestamps in UTC milliseconds.
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    let Some(s) = self.0.as_deref().filter(|_| count > 0) else { return Vec::new() };
    let limit = s.opts().and_then(|o| o.max_runs).map_or(count, |max| usize::try_from(max.saturating_sub(s.runs())).map_or(count, |r| count.min(r)));
    let Some(mut cur) = (limit > 0).then(|| s.next_run_ms()).flatten() else { return Vec::new() };
    ret_if!(s.kind() == TimerKind::After || limit == 1, vec![cur]);
    let Some(shard) = s.shard.upgrade() else { return Vec::new() };
    let spec = match lock(&shard.inner).get_by_id(s.id).map(|(_, j)| &j.body) {
      Some(JobBody::Repeat(rb)) => rb.spec.clone(),
      Some(JobBody::After(_)) => return vec![cur],
      None => return Vec::new(),
    };
    let mut out = Vec::with_capacity(limit.min(1024));
    out.push(cur);
    for _ in 1..limit {
      let next = match &spec {
        RepeatSpec::Every { period } => i64::try_from(period.as_millis()).ok().filter(|&ms| ms > 0).and_then(|ms| cur.checked_add(ms)),
        RepeatSpec::Cron(cs) => cs.0.next_utc_millis_after(cur),
      };
      let Some(next) = next.filter(|&ts| s.is_within_end_at(ts)) else { break };
      out.push(next);
      cur = next;
    }
    out
  }
}
#[derive(Default)]
struct TimerHeap {
  deadlines: Vec<Instant>,
  slots: Vec<u32>,
}
enum TaskFuture {
  Infallible(BoxFuture<'static, ()>),
  Fallible(BoxFuture<'static, Result<(), CoreError>>),
}
impl TaskFuture {
  fn poll_outcome(&mut self, cx: &mut std::task::Context<'_>) -> Poll<RunOutcome> {
    match self {
      Self::Infallible(f) => f.as_mut().poll(cx).map(|()| RunOutcome::Completed),
      Self::Fallible(f) => f.as_mut().poll(cx).map(|r| r.map_or_else(RunOutcome::Failed, |()| RunOutcome::Completed)),
    }
  }
}
enum AfterTask {
  ZeroArg(TaskFuture),
  WithContext(Box<dyn FnOnce(JobContext) -> TaskFuture + Send>),
}
trait RepeatTask<Fut>: Send + 'static {
  const NEEDS_CTX: bool;
  fn call(&mut self, make_ctx: impl FnOnce() -> JobContext) -> Fut;
}
struct ZeroArgTask<F>(F);
impl<F: FnMut() -> Fut + Send + 'static, Fut> RepeatTask<Fut> for ZeroArgTask<F> {
  const NEEDS_CTX: bool = false;
  fn call(&mut self, _make_ctx: impl FnOnce() -> JobContext) -> Fut {
    (self.0)()
  }
}
struct CtxTask<F>(F);
impl<F: FnMut(JobContext) -> Fut + Send + 'static, Fut> RepeatTask<Fut> for CtxTask<F> {
  const NEEDS_CTX: bool = true;
  fn call(&mut self, make_ctx: impl FnOnce() -> JobContext) -> Fut {
    (self.0)(make_ctx())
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
  Every { period: Duration },
  Cron(Box<(CronSchedule, i64)>),
}
impl RepeatSpec {
  fn label(&self) -> &'static str {
    if matches!(self, Self::Cron(_)) { "timer cron" } else { "timer every" }
  }
  fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    matches!(self, Self::Cron(_)) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some())
  }
  fn clear_cron_target(&mut self) {
    if let Self::Cron(cs) = self {
      cs.1 = NONE_TS;
    }
  }
  fn initial_next(&self, now: Instant, now_ms: i64, saved_rem: Option<Duration>) -> NextSchedule {
    match self {
      Self::Every { period } => NextSchedule::Delay { delay: saved_rem.unwrap_or(*period), logical: None },
      Self::Cron(_) => saved_rem.map_or(NextSchedule::Cron(now_ms), |delay| NextSchedule::Delay { delay, logical: now.checked_add(delay) }),
    }
  }
  fn plan(&mut self, state: &JobState, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    match next {
      NextSchedule::Delay { delay, logical } => compute_delay_plan(state, now, now_ms, delay, logical),
      NextSchedule::Cron(cursor) => {
        let Self::Cron(cs) = self else { return None };
        if state.has_reached_max_runs() {
          state.set_removal_reason(TimerRemovalReason::MaxRuns);
          return None;
        }
        let eff = state.opts().and_then(|o| o.start_at_ms).map_or(cursor, |s| cursor.max(s.saturating_sub(1)));
        let next = cs.0.next_utc_millis_after(eff).filter(|&ts| state.is_within_end_at(ts));
        cs.1 = next.unwrap_or(NONE_TS);
        state.set_next_run_ms(next);
        let target_ms = next?;
        let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
        let (chunk, rem) = split_sleep_chunk(now, base_delay.saturating_add(compute_bounded_jitter(state, now_ms, Some(target_ms))));
        Some(RepeatPlan { chunk, rem, logical: None, target_ms: Some(target_ms) })
      }
      NextSchedule::Evict => None,
    }
  }
}
struct RepeatBody {
  spec: RepeatSpec,
  ctrl: Arc<RepeatControl>,
  logical_deadline: Option<Instant>,
  repeat_deadline: Option<Instant>,
  backoff_override: Option<(Option<Instant>, Option<i64>)>,
  schedule_epoch: u64,
}
impl RepeatBody {
  fn signal_schedule_change(&mut self) {
    self.schedule_epoch = self.schedule_epoch.wrapping_add(1);
    self.ctrl.signal_change();
  }
  fn clear_deadline_and_signal(&mut self, clock: &VirtualClock) {
    (self.repeat_deadline, self.backoff_override) = (None, None);
    self.ctrl.set_deadline(clock, None);
    self.signal_schedule_change();
  }
}
enum JobBody {
  After(Option<AfterTask>),
  Repeat(Box<RepeatBody>),
}
impl JobBody {
  fn repeat_ctrl(&self) -> Option<&Arc<RepeatControl>> {
    if let Self::Repeat(rb) = self { Some(&rb.ctrl) } else { None }
  }
  fn wall_clock_kind(&self, opts: Option<&JobOptions>) -> Option<bool> {
    match self {
      Self::After(_) => opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some()).then_some(false),
      Self::Repeat(rb) => rb.spec.is_wall_clock(opts).then_some(true),
    }
  }
}
fn list_link_head(slots: &mut [Slot], head: &mut u32, slot: u32, list: usize) -> u32 {
  let old = std::mem::replace(head, slot);
  if old != NONE_SLOT
    && let Some(Slot::Occupied(h)) = slots.get_mut(old as usize)
  {
    h.links[list].0 = slot;
  }
  old
}
fn list_unlink(slots: &mut [Slot], slot: u32, (prev, next): (u32, u32), head: &mut u32, list: usize) -> bool {
  if prev != NONE_SLOT {
    if let Some(Slot::Occupied(p)) = slots.get_mut(prev as usize) {
      p.links[list].1 = next;
    }
  } else if *head == slot {
    *head = next;
  }
  if next != NONE_SLOT
    && let Some(Slot::Occupied(n)) = slots.get_mut(next as usize)
  {
    n.links[list].0 = prev;
  }
  prev == NONE_SLOT && next == NONE_SLOT
}
struct JobRecord {
  state: Arc<JobState>,
  ctx: Context,
  body: JobBody,
  heap_idx: u32,
  links: [(u32, u32); 3],
  remaining: Duration,
  has_paused_rem: bool,
  trigger_pending: u32,
}
impl JobRecord {
  fn plan_repeat_body(&mut self, clock: &VirtualClock, now: Instant, now_ms: i64, next: NextSchedule, signal_ctrl: bool) -> Option<RepeatPlan> {
    let JobBody::Repeat(rb) = &mut self.body else { return None };
    let plan = rb.spec.plan(&self.state, now, now_ms, next)?;
    (self.remaining, self.has_paused_rem) = (plan.rem, false);
    self.state.set_next_run_ms(plan.target_ms);
    (rb.repeat_deadline, rb.logical_deadline, rb.backoff_override) = (plan.chunk, plan.logical, None);
    rb.ctrl.set_deadline(clock, plan.chunk);
    signal_ctrl.then(|| rb.signal_schedule_change());
    Some(plan)
  }
  fn plan_and_sync_spec(&mut self, clock: &VirtualClock, now: Instant, now_ms: i64, next: NextSchedule, spec: &mut RepeatSpec) -> Option<RepeatPlan> {
    let plan = self.plan_repeat_body(clock, now, now_ms, next, false)?;
    if let JobBody::Repeat(rb) = &self.body
      && matches!(rb.spec, RepeatSpec::Cron(_))
    {
      *spec = rb.spec.clone();
    }
    Some(plan)
  }
}
enum Slot {
  Occupied(JobRecord),
  Vacant { next_free: u32 },
}
impl Slot {
  fn take_occupied(&mut self, next_free: u32) -> Option<JobRecord> {
    matches!(self, Self::Occupied(_)).then(|| match std::mem::replace(self, Self::Vacant { next_free }) {
      Self::Occupied(rec) => Some(rec),
      Self::Vacant { .. } => None,
    })?
  }
}
#[derive(Default)]
struct ShardInner {
  slots: Vec<Slot>,
  free_head: u32,
  active_head: u32,
  active_len: usize,
  seq_next: u64,
  seq_end: u64,
  wall_clock_jobs: [usize; 2],
  applied_drift_ms: i64,
  overflow_slots: FastMap<u64, usize>,
  fibers: FastMap<FiberKey, (u32, usize, Arc<FiberMeta>)>,
  cached_fiber: Option<(FiberKey, Arc<FiberMeta>)>,
  groups: FastMap<Arc<str>, (u32, usize)>,
  heap: TimerHeap,
  immediate_triggers: VecDeque<u64>,
  active_driver: Option<u64>,
  next_driver_gen: u64,
  driver_notified: bool,
  used_bit_set: bool,
  removed: bool,
}
#[repr(align(64))]
struct Shard {
  index: usize,
  runtime_id: RuntimeId,
  notify: Notify,
  clock: Arc<VirtualClock>,
  used_shards: Arc<AtomicU32>,
  sched: OnceLock<Weak<Scheduler>>,
  active_count: AtomicUsize,
  live_slots: AtomicUsize,
  group_count: AtomicUsize,
  draining: AtomicBool,
  has_driver: AtomicBool,
  has_pending_evictions: AtomicBool,
  pending_evictions: Mutex<Vec<u64>>,
  inner: Mutex<ShardInner>,
}
impl Shard {
  fn new(index: usize, runtime_id: RuntimeId, clock: Arc<VirtualClock>, used_shards: Arc<AtomicU32>) -> Arc<Self> {
    Arc::new(Self {
      index,
      runtime_id,
      notify: Notify::new(),
      clock,
      used_shards,
      sched: OnceLock::new(),
      active_count: AtomicUsize::new(0),
      live_slots: AtomicUsize::new(0),
      group_count: AtomicUsize::new(0),
      draining: AtomicBool::new(false),
      has_driver: AtomicBool::new(false),
      has_pending_evictions: AtomicBool::new(false),
      pending_evictions: Mutex::new(Vec::new()),
      inner: Mutex::new(ShardInner { free_head: NONE_SLOT, active_head: NONE_SLOT, ..ShardInner::default() }),
    })
  }
  #[inline]
  fn sched(&self) -> Option<Arc<Scheduler>> {
    self.sched.get().and_then(Weak::upgrade)
  }
  #[inline]
  fn now_on_runtime(&self) -> Option<Instant> {
    if RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.runtime_id) { Some(Instant::now()) } else { self.sched().map(|s| s.now_on_runtime()) }
  }
  #[inline]
  fn now_and_ms_on_runtime(&self) -> Option<(Instant, i64)> {
    let now = self.now_on_runtime()?;
    Some((now, self.clock.now_ms_at(now)))
  }
  #[inline]
  fn maybe_wake(&self, sched_opt: Option<&Arc<Scheduler>>, driver_gen: Option<u64>, should_notify: bool) {
    if let Some(dg) = driver_gen {
      sched_opt.cloned().or_else(|| self.sched()).inspect(|s| {
        s.active_tasks.fetch_add(1, Ordering::AcqRel);
        s.runtime.spawn(driver_loop(DriverDropGuard { sched: Arc::clone(s), shard_idx: self.index, driver_gen: dg, disarmed: false }));
      });
    } else if should_notify {
      self.notify.notify_one();
    }
  }
  #[inline]
  fn has_pending_evictions(&self) -> bool {
    self.has_pending_evictions.load(Ordering::Acquire)
  }
  #[inline]
  fn take_pending_evictions_into(&self, buf: &mut Vec<u64>) {
    ret_if!(!self.has_pending_evictions());
    let mut pending = lock(&self.pending_evictions);
    self.has_pending_evictions.store(false, Ordering::Release);
    std::mem::swap(&mut *pending, buf);
  }
  #[inline]
  fn take_pending_evictions(&self) -> Vec<u64> {
    let mut buf = Vec::new();
    self.take_pending_evictions_into(&mut buf);
    buf
  }
  fn run_drained<R>(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, f: impl FnOnce(&Arc<Self>, &mut ShardInner) -> (R, Option<EvictedJob>, Option<u64>, bool)) -> R {
    let pending_ids = self.take_pending_evictions();
    let (res, evicted, spawn_driver, should_notify) = {
      let mut inner = lock(&self.inner);
      let mut evicted = Vec::new();
      inner.evict_ids(&pending_ids, self, &mut evicted);
      let drained_empty = !evicted.is_empty() && !inner.needs_driver();
      let (res, ev, spawn_driver, notify) = f(self, &mut inner);
      evicted.extend(ev);
      (res, evicted, spawn_driver, notify || (drained_empty && inner.take_notify_token()))
    };
    drop_evicted(sched_opt.map(Arc::as_ref), Some(self), evicted);
    self.maybe_wake(sched_opt, spawn_driver, should_notify);
    res
  }
  fn remove_job_fast(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let became_empty = self.run_drained(None, |shard, inner| {
      let (ev, was_top) = inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| inner.evict_slot(s, shard, true)).map_or((None, false), |(ev, top)| (Some(ev), top));
      let notify = notify_driver && (was_top || !inner.needs_driver()) && inner.take_notify_token();
      (inner.active_len == 0 && inner.active_driver.is_none(), ev, None, notify)
    });
    if became_empty && let Some(sched) = self.sched() {
      sched.prune_if_idle();
    }
  }
  #[inline]
  fn pause_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
    let Some(Slot::Occupied(job)) = inner.slots.get_mut(slot) else { return (false, false) };
    ret_if!(!job.state.is_active() || job.state.is_paused() || job.state.has_flag(FLAG_STOPPED) || (matches!(job.body, JobBody::After(_)) && job.state.has_flag(FLAG_RUNNING)), (false, false));
    let defers = job.state.defers_schedule_while_running(job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel));
    job.state.set_next_run_ms(None);
    match &mut job.body {
      JobBody::After(_) => {
        let h_idx = std::mem::replace(&mut job.heap_idx, NONE_SLOT);
        (job.remaining, job.has_paused_rem) = (!defers)
          .then(|| (if h_idx != NONE_SLOT { inner.heap.deadlines[h_idx as usize].saturating_duration_since(now) } else { Duration::ZERO }).saturating_add(job.remaining))
          .map_or((Duration::ZERO, false), |r| (r, true));
        (true, h_idx != NONE_SLOT && inner.heap_remove_at(h_idx as usize))
      }
      JobBody::Repeat(rb) => {
        let keep_rem = matches!(&rb.spec, RepeatSpec::Every { .. }) || matches!(&rb.spec, RepeatSpec::Cron(s) if s.1 == NONE_TS);
        (job.remaining, job.has_paused_rem) = (!defers && keep_rem)
          .then(|| rb.ctrl.load_deadline(&self.clock).or(rb.repeat_deadline))
          .flatten()
          .map_or((Duration::ZERO, false), |dl| (dl.saturating_duration_since(now).saturating_add(job.remaining), true));
        rb.clear_deadline_and_signal(&self.clock);
        (true, false)
      }
    }
  }
  #[inline]
  fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let Some(now) = self.now_on_runtime() else { return false };
    let (paused, should_notify) = {
      let mut inner = lock(&self.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else { return false };
      let (paused, was_top) = self.pause_slot_locked(&mut inner, slot, now);
      (paused, paused && was_top && inner.take_notify_token())
    };
    should_notify.then(|| self.notify.notify_one());
    paused
  }
  fn resume_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> Option<(Option<u64>, bool, Option<EvictedJob>)> {
    let job = inner.get_slot_mut(slot).filter(|j| j.state.is_active() && j.state.is_paused())?;
    if job.state.defers_schedule_while_running(job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel)) {
      if let JobBody::Repeat(rb) = &mut job.body {
        rb.logical_deadline = Some(now);
        rb.signal_schedule_change();
      }
      return Some((None, false, None));
    }
    let saved_rem = std::mem::take(&mut job.has_paused_rem).then_some(std::mem::take(&mut job.remaining));
    match &job.body {
      JobBody::After(_) => Some(inner.schedule_after_or_evict(self, slot, now, now_ms, saved_rem.unwrap_or(Duration::ZERO))),
      JobBody::Repeat(rb) => {
        let next = rb.spec.initial_next(now, now_ms, saved_rem);
        Some((None, false, inner.plan_repeat_or_evict(slot, self, (now, now_ms), next, true).1))
      }
    }
  }
  fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let Some((now, now_ms)) = self.now_and_ms_on_runtime() else { return false };
    self.run_drained(None, |shard, inner| match inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| shard.resume_slot_locked(inner, s, now, now_ms)) {
      Some((dg, notify, ev)) => (true, ev, dg, notify),
      None => (false, None, None, false),
    })
  }
  #[inline]
  fn reschedule_slot_locked(&self, inner: &mut ShardInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64) -> Result<(Option<u64>, bool, Option<EvictedJob>), ScheduleError> {
    ensure!(!self.draining.load(Ordering::Acquire), ScheduleError::Draining);
    let job = inner.get_slot_mut(slot).ok_or(ScheduleError::UnsupportedReschedule)?;
    let flags = job.state.flags.load(Ordering::Acquire);
    ensure!(flags & (FLAG_CANCELLED | FLAG_FINISHED | FLAG_STOPPED) == 0 && !job.state.signal.is_aborted() && is_context_live(&job.ctx), ScheduleError::UnsupportedReschedule);
    let (is_after, was_wc) = (matches!(job.body, JobBody::After(_)), job.body.wall_clock_kind(job.state.opts()) == Some(true));
    let (next_sched, paused_rem) = match (&mut job.body, schedule) {
      (JobBody::After(fut), TimerSchedule::After(delay)) => {
        ensure!(fut.is_some() && flags & FLAG_RUNNING == 0 && job.trigger_pending == 0, ScheduleError::UnsupportedReschedule);
        (NextSchedule::Delay { delay, logical: None }, Some(delay))
      }
      (JobBody::Repeat(rb), TimerSchedule::Every(period)) => {
        let period = period.max(MIN_INTERVAL);
        if let RepeatSpec::Every { period: cur } = &mut rb.spec {
          *cur = period;
        } else {
          rb.spec = RepeatSpec::Every { period };
          job.state.kind.store(TimerKind::Every as u8, Ordering::Release);
        }
        (NextSchedule::Delay { delay: period, logical: None }, Some(period))
      }
      (JobBody::Repeat(rb), TimerSchedule::Cron(cron)) => {
        rb.spec = RepeatSpec::Cron(Box::new((apply_cron_options(cron, job.state.extra.as_deref())?, NONE_TS)));
        job.state.kind.store(TimerKind::Cron as u8, Ordering::Release);
        (NextSchedule::Cron(now_ms), None)
      }
      _ => return Err(ScheduleError::UnsupportedReschedule),
    };
    let is_now_wc = job.body.wall_clock_kind(job.state.opts()) == Some(true);
    job.trigger_pending = 0;
    let deferred = flags & FLAG_PAUSED != 0 || job.state.defers_schedule_while_running(flags);
    (job.remaining, job.has_paused_rem) = if deferred && flags & FLAG_PAUSED != 0 { paused_rem.map_or((Duration::ZERO, false), |r| (r, true)) } else { (Duration::ZERO, false) };
    if deferred {
      job.state.set_next_run_ms(None);
      if let JobBody::Repeat(rb) = &mut job.body {
        rb.logical_deadline = (flags & FLAG_PAUSED == 0).then_some(now);
        rb.clear_deadline_and_signal(&self.clock);
      }
    } else if let JobBody::Repeat(rb) = &mut job.body {
      rb.logical_deadline = None;
    }
    if was_wc != is_now_wc {
      inner.wall_clock_jobs[1] = if is_now_wc { inner.wall_clock_jobs[1] + 1 } else { inner.wall_clock_jobs[1] - 1 };
    }
    ret_if!(deferred, Ok((None, false, None)));
    Ok(if is_after {
      inner.schedule_after_or_evict(self, slot, now, now_ms, if let NextSchedule::Delay { delay, .. } = next_sched { delay } else { Duration::ZERO })
    } else {
      (None, false, inner.plan_repeat_or_evict(slot, self, (now, now_ms), next_sched, true).1)
    })
  }
  #[inline]
  fn reschedule_job(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, job_id: u64, schedule: TimerSchedule, require_active: bool) -> Result<bool, ScheduleError> {
    let (now, now_ms) = self.now_and_ms_on_runtime().ok_or(ScheduleError::UnsupportedReschedule)?;
    self.run_drained(sched_opt, |shard, inner| match inner.get_by_id(job_id).filter(|(_, j)| !require_active || j.state.is_active()).map(|(s, _)| s) {
      Some(slot) => match shard.reschedule_slot_locked(inner, slot, schedule, now, now_ms) {
        Ok((dg, notify, ev)) => (Ok(true), ev, dg, notify),
        Err(err) => (Err(err), None, None, false),
      },
      None if require_active => (Ok(false), None, None, false),
      None => (Err(ScheduleError::UnsupportedReschedule), None, None, false),
    })
  }
  #[inline]
  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    ret_if!(self.draining.load(Ordering::Acquire), false);
    let (spawn_driver, should_notify) = {
      let mut inner = lock(&self.inner);
      ret_if!(self.draining.load(Ordering::Acquire), false);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.has_flag(FLAG_STOPPED) && !j.state.has_reached_max_runs()) else {
        return false;
      };
      let is_running = job.state.has_flag(FLAG_RUNNING);
      match &job.body {
        JobBody::After(f) => {
          ret_if!(is_running || job.trigger_pending != 0 || f.is_none(), false);
          job.trigger_pending = 1;
          inner.immediate_triggers.push_back(job_id);
          let dg = inner.ensure_driver_gen(self);
          (dg, dg.is_none() && inner.take_notify_token())
        }
        JobBody::Repeat(rb) => {
          match job.state.overlap_policy() {
            OverlapPolicy::Skip => ret_if!(is_running || job.trigger_pending != 0, false),
            OverlapPolicy::BufferOne | OverlapPolicy::CancelOther => ret_if!(job.trigger_pending != 0, false),
            OverlapPolicy::AllowAll => ret_if!(job.state.opts().and_then(|o| o.max_runs).is_some_and(|max| job.state.runs().saturating_add(u64::from(job.trigger_pending)) >= max), false),
          }
          job.trigger_pending = job.trigger_pending.saturating_add(1);
          rb.ctrl.signal_change();
          (None, false)
        }
      }
    };
    self.maybe_wake(None, spawn_driver, should_notify);
    true
  }
}
impl ShardInner {
  fn needs_driver(&self) -> bool {
    !self.heap.deadlines.is_empty() || !self.immediate_triggers.is_empty()
  }
  #[inline]
  fn slot_for_id(&self, id: u64) -> Option<usize> {
    ret_if!(id == 0, None);
    let low = (id & SLOT_MASK) as usize;
    if low < SLOT_MASK as usize { Some(low) } else { self.overflow_slots.get(&id).copied() }
  }
  #[inline]
  fn get_by_id(&self, id: u64) -> Option<(usize, &JobRecord)> {
    let slot = self.slot_for_id(id)?;
    if let Slot::Occupied(rec) = self.slots.get(slot)?
      && rec.state.id == id
    {
      Some((slot, rec))
    } else {
      None
    }
  }
  fn take_notify_token(&mut self) -> bool {
    !std::mem::replace(&mut self.driver_notified, true)
  }
  #[inline]
  fn get_mut_by_id(&mut self, id: u64) -> Option<(usize, &mut JobRecord)> {
    let slot = self.slot_for_id(id)?;
    if let Slot::Occupied(rec) = self.slots.get_mut(slot)?
      && rec.state.id == id
    {
      Some((slot, rec))
    } else {
      None
    }
  }
  #[inline]
  fn get_slot_mut(&mut self, slot: usize) -> Option<&mut JobRecord> {
    if let Slot::Occupied(rec) = self.slots.get_mut(slot)? { Some(rec) } else { None }
  }
  #[inline]
  fn heap_remove_slot(&mut self, slot: usize) -> bool {
    let Some(Slot::Occupied(rec)) = self.slots.get_mut(slot) else { return false };
    let idx = std::mem::replace(&mut rec.heap_idx, NONE_SLOT);
    idx != NONE_SLOT && self.heap_remove_at(idx as usize)
  }
  #[inline]
  fn heap_pop(&mut self) {
    if let Some(&top_s) = self.heap.slots.first() {
      Self::set_slot_heap_idx(&mut self.slots, top_s, NONE_SLOT);
      let _ = self.heap_remove_at(0);
    }
  }
  #[inline]
  fn set_slot_heap_idx(slots: &mut [Slot], slot: u32, idx: u32) {
    if let Some(Slot::Occupied(rec)) = slots.get_mut(slot as usize) {
      rec.heap_idx = idx;
    }
  }
  #[inline(always)]
  fn heap_write(&mut self, idx: usize, deadline: Instant, slot: u32) {
    (self.heap.deadlines[idx], self.heap.slots[idx]) = (deadline, slot);
    Self::set_slot_heap_idx(&mut self.slots, slot, idx as u32);
  }
  #[inline]
  fn heap_sift_up(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    while idx > 0 && self.heap.deadlines[(idx - 1) >> 2] > deadline {
      let p = (idx - 1) >> 2;
      self.heap_write(idx, self.heap.deadlines[p], self.heap.slots[p]);
      idx = p;
    }
    self.heap_write(idx, deadline, slot);
  }
  #[inline]
  fn heap_sift_down(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    let len = self.heap.deadlines.len();
    while (idx << 2) + 1 < len {
      let first = (idx << 2) + 1;
      let (mut min_i, mut min_d) = (first, self.heap.deadlines[first]);
      for (off, &d) in self.heap.deadlines[(first + 1)..(first + 4).min(len)].iter().enumerate() {
        (d < min_d).then(|| (min_i, min_d) = (first + 1 + off, d));
      }
      if deadline <= min_d {
        break;
      }
      self.heap_write(idx, min_d, self.heap.slots[min_i]);
      idx = min_i;
    }
    self.heap_write(idx, deadline, slot);
  }
  #[inline]
  fn heap_upsert_at(&mut self, slot: usize, existing_idx: u32, deadline: Instant) {
    if existing_idx != NONE_SLOT && (existing_idx as usize) < self.heap.deadlines.len() {
      let (idx, old) = (existing_idx as usize, self.heap.deadlines[existing_idx as usize]);
      if deadline < old {
        self.heap_sift_up(idx, deadline, slot as u32);
      } else if deadline > old {
        self.heap_sift_down(idx, deadline, slot as u32);
      }
      return;
    }
    let idx = self.heap.deadlines.len();
    self.heap.deadlines.push(deadline);
    self.heap.slots.push(slot as u32);
    self.heap_sift_up(idx, deadline, slot as u32);
  }
  #[inline]
  fn heap_remove_at(&mut self, idx: usize) -> bool {
    let (Some(last_d), Some(last_s)) = (self.heap.deadlines.pop(), self.heap.slots.pop()) else { return false };
    if idx < self.heap.deadlines.len() {
      if idx > 0 && last_d < self.heap.deadlines[(idx - 1) >> 2] {
        self.heap_sift_up(idx, last_d, last_s);
      } else {
        self.heap_sift_down(idx, last_d, last_s);
      }
    }
    idx == 0
  }
  fn heap_compact_marked(&mut self) {
    let mut write = 0usize;
    for read in 0..self.heap.slots.len() {
      let s = self.heap.slots[read];
      if s != NONE_SLOT {
        (self.heap.deadlines[write], self.heap.slots[write]) = (self.heap.deadlines[read], s);
        Self::set_slot_heap_idx(&mut self.slots, s, write as u32);
        write += 1;
      }
    }
    self.heap.deadlines.truncate(write);
    self.heap.slots.truncate(write);
    for i in (0..if write > 1 { ((write - 2) >> 2) + 1 } else { 0 }).rev() {
      self.heap_sift_down(i, self.heap.deadlines[i], self.heap.slots[i]);
    }
  }
  fn evict_ids(&mut self, ids: &[u64], shard: &Shard, out: &mut Vec<EvictedJob>) {
    ret_if!(ids.is_empty());
    let before = self.active_len;
    for &job_id in ids {
      if let Some((s, _)) = self.get_by_id(job_id)
        && let Some((ev, _)) = self.evict_slot(s, shard, false)
      {
        out.push(ev);
      }
    }
    (self.active_len != before).then(|| shard.live_slots.store(self.active_len, Ordering::Release));
  }
  #[inline]
  fn adjust_wall_clock(&mut self, body: &JobBody, opts: Option<&JobOptions>, add: bool) {
    if let Some(is_repeat) = body.wall_clock_kind(opts) {
      let c = &mut self.wall_clock_jobs[usize::from(is_repeat)];
      *c = if add { *c + 1 } else { *c - 1 };
    }
  }
  fn insert_job(
    &mut self, shard: &Arc<Shard>, ctx: Context, (fiber_key, meta_opt): (FiberKey, Option<Arc<FiberMeta>>), body: JobBody, extra: Option<Box<JobExtra>>, signal: AbortSignal,
  ) -> (usize, Arc<JobState>) {
    let slot = if self.free_head != NONE_SLOT
      && let Some(&Slot::Vacant { next_free }) = self.slots.get(self.free_head as usize)
    {
      std::mem::replace(&mut self.free_head, next_free) as usize
    } else {
      self.slots.push(Slot::Vacant { next_free: NONE_SLOT });
      self.slots.len() - 1
    };
    if self.seq_next == self.seq_end {
      let base = NEXT_JOB_SEQ.0.fetch_add(SEQ_BATCH_SIZE, Ordering::Relaxed);
      (self.seq_next, self.seq_end) = (base, base.wrapping_add(SEQ_BATCH_SIZE));
    }
    let seq = self.seq_next;
    self.seq_next = seq.wrapping_add(1);
    let low_slot = (slot as u64).min(SLOT_MASK);
    let id = (seq << SEQ_SHIFT) | (((shard.index as u64) & SHARD_MASK_U64) << SLOT_BITS) | low_slot;
    (slot >= SLOT_MASK as usize).then(|| self.overflow_slots.insert(id, slot));
    let kind = match &body {
      JobBody::After(_) => TimerKind::After,
      JobBody::Repeat(rb) if matches!(rb.spec, RepeatSpec::Cron(_)) => TimerKind::Cron,
      JobBody::Repeat(_) => TimerKind::Every,
    };
    let state = Arc::new(JobState::new(id, fiber_key, kind, extra, signal, shard));
    shard.active_count.fetch_add(1, Ordering::AcqRel);
    let bit = 1u32 << shard.index;
    (!std::mem::replace(&mut self.used_bit_set, true)).then(|| shard.used_shards.fetch_or(bit, Ordering::Release));
    let old_fiber = match self.fibers.entry(fiber_key) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.slots, &mut e.get_mut().0, slot as u32, LIST_FIBER)
      }
      Entry::Vacant(e) => {
        let meta =
          self.cached_fiber.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m).or(meta_opt).unwrap_or_else(|| Arc::new(FiberMeta { shard_mask: AtomicU32::new(0), sub: Arc::new(OnceLock::new()) }));
        (meta.shard_mask.load(Ordering::Relaxed) & bit == 0).then(|| meta.shard_mask.fetch_or(bit, Ordering::SeqCst));
        e.insert((slot as u32, 1, meta));
        NONE_SLOT
      }
    };
    let old_group = state.extra.as_deref().and_then(|ex| ex.group.as_ref()).map_or(NONE_SLOT, |g| match self.groups.entry(Arc::clone(g)) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.slots, &mut e.get_mut().0, slot as u32, LIST_GROUP)
      }
      Entry::Vacant(e) => {
        e.insert((slot as u32, 1));
        shard.group_count.fetch_add(1, Ordering::AcqRel);
        NONE_SLOT
      }
    });
    let old_active = list_link_head(&mut self.slots, &mut self.active_head, slot as u32, LIST_ACTIVE);
    self.adjust_wall_clock(&body, state.opts(), true);
    let links = [(NONE_SLOT, old_active), (NONE_SLOT, old_fiber), (NONE_SLOT, old_group)];
    self.slots[slot] = Slot::Occupied(JobRecord { state: Arc::clone(&state), ctx, body, heap_idx: NONE_SLOT, links, remaining: Duration::ZERO, has_paused_rem: false, trigger_pending: 0 });
    self.active_len += 1;
    shard.live_slots.store(self.active_len, Ordering::Release);
    (slot, state)
  }
  #[inline]
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord, shard: &Shard) -> Option<Arc<FiberMeta>> {
    let fk = record.state.fiber_key;
    let empty = self.fibers.get_mut(&fk).is_some_and(|(head, len, _)| {
      *len = len.saturating_sub(1);
      list_unlink(&mut self.slots, slot as u32, record.links[LIST_FIBER], head, LIST_FIBER)
    });
    empty.then(|| self.fibers.remove(&fk)).flatten().and_then(|(_, _, meta)| self.cached_fiber.replace((fk, meta))).map(|(_, old_meta)| {
      old_meta.shard_mask.fetch_and(!(1u32 << shard.index), Ordering::AcqRel);
      old_meta
    })
  }
  #[inline]
  fn cleanup_evicted_maps(&mut self, slot: usize, record: &JobRecord, shard: &Shard, unlink_group: bool, store_live: bool) {
    (slot < NONE_SLOT as usize).then(|| self.free_head = slot as u32);
    let _ = list_unlink(&mut self.slots, slot as u32, record.links[LIST_ACTIVE], &mut self.active_head, LIST_ACTIVE);
    self.active_len -= 1;
    store_live.then(|| shard.live_slots.store(self.active_len, Ordering::Release));
    self.adjust_wall_clock(&record.body, record.state.opts(), false);
    (slot >= SLOT_MASK as usize).then(|| self.overflow_slots.remove(&record.state.id));
    if unlink_group
      && let Some(group) = record.state.group()
      && self.groups.get_mut(group).is_some_and(|(head, len)| {
        *len = len.saturating_sub(1);
        list_unlink(&mut self.slots, slot as u32, record.links[LIST_GROUP], head, LIST_GROUP)
      })
    {
      self.groups.remove(group);
      shard.group_count.fetch_sub(1, Ordering::AcqRel);
    }
  }
  fn evict_slot(&mut self, slot: usize, shard: &Shard, store_live: bool) -> Option<(EvictedJob, bool)> {
    let prev_free = self.free_head;
    let record = self.slots.get_mut(slot)?.take_occupied(prev_free)?;
    let was_top = record.heap_idx != NONE_SLOT && self.heap_remove_at(record.heap_idx as usize);
    self.cleanup_evicted_maps(slot, &record, shard, true, store_live);
    (record.state.transition_flags(FLAG_EVICTED, FLAG_COUNTED) & FLAG_COUNTED != 0).then(|| shard.active_count.fetch_sub(1, Ordering::AcqRel));
    record.body.repeat_ctrl().inspect(|c| c.signal_change());
    let sub = self.unlink_fiber_slot(slot, &record, shard);
    Some(((record, sub), was_top))
  }
  fn realign_wall_clock_jobs(&mut self, clock: &VirtualClock, now: Instant, now_ms: i64) {
    ret_if!(self.wall_clock_jobs == [0, 0]);
    let mut cur = self.active_head;
    while cur != NONE_SLOT {
      let slot = cur as usize;
      let Some(Slot::Occupied(j)) = self.slots.get_mut(slot) else { break };
      cur = j.links[LIST_ACTIVE].1;
      if j.state.is_active() && !j.state.is_paused() && !j.state.has_flag(FLAG_RUNNING) {
        match &j.body {
          JobBody::After(_) => {
            let rem = j.remaining.saturating_add(if j.heap_idx != NONE_SLOT { self.heap.deadlines[j.heap_idx as usize].saturating_duration_since(now) } else { Duration::ZERO });
            if let Some(delay) = realign_window(&j.state, now_ms, || rem) {
              let (h_idx, dl) = set_job_chunk(j, now, delay);
              let _ = self.apply_chunk_to_heap(slot, h_idx, dl);
            }
          }
          JobBody::Repeat(rb) if rb.spec.is_wall_clock(j.state.opts()) => {
            if matches!(rb.spec, RepeatSpec::Every { .. }) {
              let _ = realign_window(&j.state, now_ms, || rb.ctrl.load_deadline(clock).map_or(Duration::ZERO, |dl| dl.saturating_duration_since(now)).saturating_add(j.remaining));
            }
            rb.ctrl.notify.notify_one();
          }
          _ => {}
        }
      }
    }
  }
  fn terminal_evict_slot(&mut self, slot: usize, shard: &Shard, mask: u8) -> Option<EvictedJob> {
    let _ = self.get_slot_mut(slot).map(|j| j.state.mark_terminal(mask, Some(shard)));
    self.evict_slot(slot, shard, true).map(|(ev, _)| ev)
  }
  fn plan_repeat_or_evict(&mut self, slot: usize, shard: &Shard, (now, now_ms): (Instant, i64), next: NextSchedule, signal: bool) -> (Option<RepeatPlan>, Option<EvictedJob>) {
    match self.get_slot_mut(slot).and_then(|j| j.plan_repeat_body(&shard.clock, now, now_ms, next, signal)) {
      Some(plan) => (Some(plan), None),
      None => (None, self.terminal_evict_slot(slot, shard, FLAG_FINISHED)),
    }
  }
  fn evict_list_batch(&mut self, shard: &Shard, mut cur: u32, list: usize, unlink_group: bool, unlink_fiber: bool, out: &mut Vec<EvictedJob>) -> usize {
    let (mut uncount_total, mut marked, mut first_heap) = (0usize, 0usize, NONE_SLOT);
    while cur != NONE_SLOT {
      let (idx, prev_free) = (cur as usize, self.free_head);
      let Some(record) = self.slots.get_mut(idx).and_then(|s| s.take_occupied(prev_free)) else { break };
      cur = record.links[list].1;
      if record.heap_idx != NONE_SLOT {
        match marked {
          0 => first_heap = record.heap_idx,
          1 => (self.heap.slots[first_heap as usize], self.heap.slots[record.heap_idx as usize]) = (NONE_SLOT, NONE_SLOT),
          _ => self.heap.slots[record.heap_idx as usize] = NONE_SLOT,
        }
        marked += 1;
      }
      self.cleanup_evicted_maps(idx, &record, shard, unlink_group, false);
      let meta = unlink_fiber.then(|| self.unlink_fiber_slot(idx, &record, shard)).flatten();
      let prev = record.state.transition_flags(FLAG_CANCELLED | FLAG_FINISHED | FLAG_EVICTED, FLAG_COUNTED);
      record.state.next_run_ms.store(NONE_TS, Ordering::Release);
      (prev & FLAG_CANCELLED == 0).then(|| record.state.wake_cancel_waiters(prev));
      uncount_total += usize::from(prev & FLAG_COUNTED != 0);
      record.body.repeat_ctrl().inspect(|c| c.signal_change());
      out.push((record, meta));
    }
    shard.live_slots.store(self.active_len, Ordering::Release);
    if self.active_len == 0 {
      self.heap.deadlines.clear();
      self.heap.slots.clear();
    } else if marked == 1 {
      let _ = self.heap_remove_at(first_heap as usize);
    } else if marked > 1 {
      self.heap_compact_marked();
    }
    (uncount_total > 0).then(|| shard.active_count.fetch_sub(uncount_total, Ordering::AcqRel));
    uncount_total
  }
  fn apply_chunk_to_heap(&mut self, slot: usize, h_idx: u32, deadline_opt: Option<Instant>) -> Option<Instant> {
    if let Some(deadline) = deadline_opt {
      self.heap_upsert_at(slot, h_idx, deadline);
    } else if h_idx != NONE_SLOT {
      let _ = self.heap_remove_slot(slot);
    }
    deadline_opt
  }
  fn ensure_driver_gen(&mut self, shard: &Shard) -> Option<u64> {
    self.active_driver.is_none().then(|| {
      self.next_driver_gen = self.next_driver_gen.wrapping_add(1);
      self.active_driver = Some(self.next_driver_gen);
      self.driver_notified = true;
      shard.has_driver.store(true, Ordering::Release);
      self.next_driver_gen
    })
  }
  #[inline]
  fn schedule_after_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, delay: Duration) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.heap.deadlines.first().copied();
    let step = self.get_slot_mut(slot).and_then(|j| {
      let plan = compute_delay_plan(&j.state, now, now_ms, delay, None)?;
      (j.remaining, j.has_paused_rem) = (plan.rem, false);
      j.state.set_next_run_ms(plan.target_ms);
      Some((j.heap_idx, plan.chunk))
    });
    let Some((h_idx, dl)) = step else {
      let evicted = self.terminal_evict_slot(slot, shard, FLAG_FINISHED);
      return (None, self.active_driver.is_some() && !self.needs_driver() && self.take_notify_token(), evicted);
    };
    let maybe_deadline = self.apply_chunk_to_heap(slot, h_idx, dl);
    let driver_gen = self.ensure_driver_gen(shard);
    let needs_wake = driver_gen.is_none() && (prev_top.is_none() || maybe_deadline.is_some_and(|d| prev_top.is_some_and(|top| d < top)));
    (driver_gen, needs_wake && self.take_notify_token(), None)
  }
}
fn realign_window(state: &JobState, now_ms: i64, rem_dl: impl FnOnce() -> Duration) -> Option<Duration> {
  let opts = state.opts()?;
  let has_end = opts.end_at_ms.is_some();
  ret_if!(has_end && !state.is_within_end_at(now_ms), Some(Duration::ZERO));
  if let Some(start) = opts.start_at_ms
    && let Some(target) = load_ts(&state.next_run_ms)
    && (now_ms < start || target == start)
  {
    return Some(Duration::from_millis(target.max(start).saturating_sub(now_ms).max(0) as u64));
  }
  if has_end {
    state.set_next_run_ms(delay_to_ms(rem_dl()).and_then(|ms| now_ms.checked_add(ms)));
  }
  None
}
struct RepeatPlan {
  chunk: Option<Instant>,
  rem: Duration,
  logical: Option<Instant>,
  target_ms: Option<i64>,
}
impl RepeatPlan {
  fn clear(&mut self) {
    (self.chunk, self.rem, self.logical, self.target_ms) = (None, Duration::ZERO, None, None);
  }
  fn set_chunk(&mut self, now: Instant, delay: Duration, clock: &VirtualClock, ctrl: &RepeatControl, update_ctrl: bool) -> Option<Instant> {
    (self.chunk, self.rem) = split_sleep_chunk(now, delay);
    update_ctrl.then(|| ctrl.set_deadline(clock, self.chunk));
    self.chunk
  }
  fn plan_next(&mut self, spec: &mut RepeatSpec, state: &JobState, (now, now_ms): (Instant, i64), resched: bool, (due, cron_t): (Option<Instant>, Option<i64>)) -> Option<Option<i64>> {
    let next = compute_next_repeat_schedule(spec, state, now, now_ms, resched, due, cron_t);
    *self = spec.plan(state, now, now_ms, next)?;
    Some(self.target_ms)
  }
  fn advance_and_publish(&mut self, spec: &mut RepeatSpec, (state, clock, ctrl): (&JobState, &VirtualClock, &RepeatControl), at: (Instant, i64), prev: (Option<Instant>, Option<i64>)) -> bool {
    let Some(target_ms) = self.plan_next(spec, state, at, false, prev) else { return false };
    state.set_next_run_ms(target_ms);
    ctrl.set_deadline(clock, self.chunk);
    true
  }
  fn plan_active_next(
    &mut self, spec: &mut RepeatSpec, (state, shard, ctrl): (&JobState, &Shard, &RepeatControl), local_epoch: u64, at: (Instant, i64), resched: bool, prev: (Option<Instant>, Option<i64>),
  ) {
    let can_plan = !state.is_paused() && !state.has_flag(FLAG_STOPPED) && !shard.draining.load(Ordering::Acquire) && !state.has_reached_max_runs();
    let ts = can_plan.then(|| self.plan_next(spec, state, at, resched, prev)).flatten().unwrap_or_else(|| {
      self.clear();
      None
    });
    (ctrl.epoch.load(Ordering::Acquire) == local_epoch && (ts.is_none() || (!state.is_paused() && !state.is_cancelled()))).then(|| state.set_next_run_ms(ts));
  }
  fn realign_drift(&mut self, spec: &RepeatSpec, state: &JobState, clock: &VirtualClock, ctrl: &RepeatControl, (now, now_ms): (Instant, i64), update_ctrl: bool) {
    match spec {
      RepeatSpec::Cron(cs) if cs.1 != NONE_TS => {
        let delay = if !state.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(cs.1.saturating_sub(now_ms).max(0) as u64) };
        self.set_chunk(now, delay, clock, ctrl, update_ctrl);
      }
      RepeatSpec::Every { .. } => {
        if let Some(delay) = realign_window(state, now_ms, || self.chunk.map_or(Duration::ZERO, |dl| dl.saturating_duration_since(now)).saturating_add(self.rem)) {
          let dl = self.set_chunk(now, delay, clock, ctrl, update_ctrl);
          self.logical = if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) };
        }
      }
      _ => {}
    }
  }
}
fn split_sleep_chunk(now: Instant, delay: Duration) -> (Option<Instant>, Duration) {
  if delay <= MAX_SLEEP_CHUNK {
    (now.checked_add(delay), Duration::ZERO)
  } else {
    now.checked_add(MAX_SLEEP_CHUNK).map_or((None, Duration::ZERO), |dl| (Some(dl), delay.saturating_sub(MAX_SLEEP_CHUNK)))
  }
}
fn compute_delay_plan(state: &JobState, now: Instant, now_ms: i64, delay: Duration, logical: Option<Instant>) -> Option<RepeatPlan> {
  let mut target_ms = delay_to_ms(delay).and_then(|ms| now_ms.checked_add(ms));
  let Some(opts) = state.opts() else {
    let (chunk, rem) = split_sleep_chunk(now, delay);
    return Some(RepeatPlan { chunk, rem, logical: logical.or_else(|| if delay <= MAX_SLEEP_CHUNK { chunk } else { now.checked_add(delay) }), target_ms });
  };
  if opts.max_runs.is_some_and(|max| state.runs() >= max) {
    state.set_removal_reason(TimerRemovalReason::MaxRuns);
    return None;
  }
  let (mut eff, mut logical_dl) = (delay, logical.or_else(|| now.checked_add(delay)));
  if let Some(start) = opts.start_at_ms
    && target_ms.is_some_and(|ts| ts < start)
  {
    (target_ms, eff) = (Some(start), Duration::from_millis(start.saturating_sub(now_ms).max(0) as u64));
    logical_dl = now.checked_add(eff);
  }
  if opts.end_at_ms.is_some_and(|end| target_ms.is_none_or(|ts| ts > end)) {
    state.set_next_run_ms(None);
    return None;
  }
  let (chunk, rem) = split_sleep_chunk(now, eff.saturating_add(compute_bounded_jitter(state, now_ms, target_ms)));
  Some(RepeatPlan { chunk, rem, logical: logical_dl, target_ms })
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
  drain_notify: Notify,
  clock: Arc<VirtualClock>,
  used_shards: Arc<AtomicU32>,
  running_count: AtomicUsize,
  active_tasks: AtomicUsize,
  draining: AtomicBool,
  removed: AtomicBool,
  by_name: Mutex<FastMap<Arc<str>, u64>>,
  fiber_meta: Mutex<FastMap<FiberKey, Arc<FiberMeta>>>,
  shards: [Arc<Shard>; SHARD_COUNT],
}
fn cache_sched(id: RuntimeId, sched: &Arc<Scheduler>) {
  let _ = CACHED_SCHED.try_with(|cell| *cell.borrow_mut() = Some((id, Arc::clone(sched))));
}
fn with_cached_sched<T>(id: RuntimeId, f: impl FnOnce(&Arc<Scheduler>) -> T) -> Option<T> {
  CACHED_SCHED.try_with(|cell| cell.borrow().as_ref().filter(|(cid, s)| *cid == id && !s.removed.load(Ordering::Acquire)).map(|(_, s)| f(s))).ok().flatten()
}
fn current_scheduler() -> Option<Arc<Scheduler>> {
  let id = RuntimeHandle::try_current().ok()?.id();
  with_cached_sched(id, Arc::clone).or_else(|| lock(&SCHEDULERS).get(&id).cloned().inspect(|s| cache_sched(id, s)))
}
fn get_or_create_scheduler_for(handle: &RuntimeHandle) -> Arc<Scheduler> {
  let id = handle.id();
  with_cached_sched(id, Arc::clone).unwrap_or_else(|| {
    let sched = lock(&SCHEDULERS)
      .entry(id)
      .or_insert_with(|| {
        let (clock, used_shards) = (Arc::new(VirtualClock::new()), Arc::new(AtomicU32::new(0)));
        let shards = std::array::from_fn(|i| Shard::new(i, id, Arc::clone(&clock), Arc::clone(&used_shards)));
        let sched = Arc::new(Scheduler {
          runtime_id: id,
          runtime: handle.clone(),
          idle_notify: Notify::new(),
          drain_notify: Notify::new(),
          clock,
          used_shards,
          running_count: AtomicUsize::new(0),
          active_tasks: AtomicUsize::new(0),
          draining: AtomicBool::new(false),
          removed: AtomicBool::new(false),
          by_name: Mutex::new(FastMap::default()),
          fiber_meta: Mutex::new(FastMap::default()),
          shards,
        });
        sched.shards.iter().for_each(|s| drop(s.sched.set(Arc::downgrade(&sched))));
        sched
      })
      .clone();
    cache_sched(id, &sched);
    sched
  })
}
fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  x ^ (x >> 31)
}
fn compute_bounded_jitter(state: &JobState, clock_ms: i64, target_ms: Option<i64>) -> Duration {
  let Some(opts) = state.opts() else { return Duration::ZERO };
  let Some(mut max_jitter) = opts.jitter.filter(|d| !d.is_zero()) else { return Duration::ZERO };
  if let (Some(end), Some(target)) = (opts.end_at_ms, target_ms) {
    max_jitter = max_jitter.min(Duration::from_millis(end.saturating_sub(target).max(0) as u64));
    ret_if!(max_jitter.is_zero(), Duration::ZERO);
  }
  let max_ns = max_jitter.as_nanos();
  let seed = splitmix64(state.id) ^ splitmix64(state.runs().wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (clock_ms as u64));
  let offset_ns = if max_ns <= u128::from(u64::MAX) {
    u128::from((max_ns as u64).checked_add(1).map_or(seed, |span| seed % span))
  } else {
    ((u128::from(splitmix64(seed)) << 64) | u128::from(seed)) % max_ns.saturating_add(1)
  };
  Duration::new((offset_ns / 1_000_000_000) as u64, (offset_ns % 1_000_000_000) as u32)
}
fn set_job_chunk(job: &mut JobRecord, now: Instant, delay: Duration) -> (u32, Option<Instant>) {
  let (deadline_opt, extra_rem) = split_sleep_chunk(now, delay);
  (job.remaining, job.has_paused_rem) = (extra_rem, false);
  (job.heap_idx, deadline_opt)
}
struct OneshotDispatch {
  state: Arc<JobState>,
  ctx: Context,
  run_number: u64,
  fire_time_ms: i64,
  is_manual_trigger: bool,
  task: AfterTask,
  job_ctx: Option<JobContext>,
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
    if self.sched.draining.load(Ordering::Acquire) || shard.active_count.load(Ordering::Acquire) == 0 || !shard.has_driver.load(Ordering::Acquire) || self.state.name().is_some() {
      return shard.remove_job_fast(self.state.id, false);
    }
    let hit_threshold = {
      let mut pending = lock(&shard.pending_evictions);
      pending.push(self.state.id);
      shard.has_pending_evictions.store(true, Ordering::SeqCst);
      pending.len() >= PENDING_EVICT_WAKE_THRESHOLD
    };
    if !shard.has_driver.load(Ordering::SeqCst) {
      shard.remove_job_fast(self.state.id, false);
    } else if hit_threshold || shard.active_count.load(Ordering::Acquire) == 0 {
      shard.notify.notify_one();
    }
    emit_removed(Some(&self.sched), Some(shard), &self.ctx, &self.state);
  }
}
fn remove_name_if_matches(by_name: &mut FastMap<Arc<str>, u64>, state: &JobState) {
  if let Some(name) = state.name().filter(|&n| by_name.get(n) == Some(&state.id)) {
    by_name.remove(name);
  }
}
fn drop_evicted<I: AsRef<[EvictedJob]> + IntoIterator<Item = EvictedJob>>(sched: Option<&Scheduler>, shard: Option<&Shard>, items: I) {
  ret_if!(items.as_ref().is_empty());
  if items.as_ref().iter().any(|(rec, _)| rec.state.name().is_some()) {
    let upgraded = sched.is_none().then(|| shard.and_then(Shard::sched)).flatten();
    if let Some(s) = sched.or(upgraded.as_deref()) {
      let mut by_name = lock(&s.by_name);
      items.as_ref().iter().for_each(|(rec, _)| remove_name_if_matches(&mut by_name, &rec.state));
    }
  }
  items.into_iter().for_each(|(JobRecord { state, ctx, body, .. }, meta)| {
    drop((meta, body));
    emit_removed(sched, shard, &ctx, &state);
  });
}
fn note_fiber_disposed(state: &JobState, ctx: &Context) {
  (!is_context_live(ctx) || state.signal.is_aborted()).then(|| state.set_removal_reason(TimerRemovalReason::FiberDisposed));
}
fn check_cancelled_or_disposed(state: &JobState, ctx: &Context) -> bool {
  ret_if!(!state.is_cancelled() && is_context_live(ctx), false);
  note_fiber_disposed(state, ctx);
  true
}
fn should_stop_repeat(state: &JobState, shard: &Shard, now_ms: Option<i64>, check_stopped: bool) -> bool {
  if shard.draining.load(Ordering::Acquire) {
    state.set_removal_reason(TimerRemovalReason::Drained);
    return true;
  }
  ret_if!(check_stopped && state.has_flag(FLAG_STOPPED), true);
  let Some(ms) = now_ms else { return false };
  if state.has_reached_max_runs() {
    state.set_removal_reason(TimerRemovalReason::MaxRuns);
    return true;
  }
  !state.is_within_end_at(ms)
}
enum StartInvoke<T> {
  Cancelled,
  Panicked(Box<dyn std::any::Any + Send>),
  Ready(T),
}
fn start_and_invoke<T>(ctx: &Context, state: &JobState, run_number: u64, fire_time_ms: i64, is_manual_trigger: bool, invoke: impl FnOnce() -> T) -> StartInvoke<T> {
  ret_if!(check_cancelled_or_disposed(state, ctx), StartInvoke::Cancelled);
  let _ = ctx.emit_with::<TimerStartedEvent>(|| TimerStartedPayload::new(state, fire_time_ms, run_number, is_manual_trigger));
  ret_if!(check_cancelled_or_disposed(state, ctx), StartInvoke::Cancelled);
  std::panic::catch_unwind(AssertUnwindSafe(invoke)).map_or_else(StartInvoke::Panicked, StartInvoke::Ready)
}
fn get_or_init_fiber_meta(sched: &Arc<Scheduler>, fk: FiberKey, signal: &AbortSignal, fiber: &cordis_core::Fiber, ctx: &Context) -> Result<Option<Arc<FiberMeta>>, ScheduleError> {
  let (meta, needs_sub) = {
    let mut fm = lock(&sched.fiber_meta);
    ret_if!(sched.removed.load(Ordering::Acquire), Ok(None));
    match fm.entry(fk) {
      Entry::Occupied(e) => (Arc::clone(e.get()), false),
      Entry::Vacant(e) => {
        let m = Arc::new(FiberMeta { shard_mask: AtomicU32::new(0), sub: Arc::new(OnceLock::new()) });
        (Arc::clone(e.insert(m)), true)
      }
    }
  };
  if needs_sub {
    let weak = Arc::downgrade(sched);
    let _ = meta.sub.set(signal.on_abort_scoped(move || {
      if let Some(s) = weak.upgrade() {
        s.cancel_fiber(fk);
      }
    }));
    if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
      sched.cancel_fiber(fk);
      return Err(ScheduleError::InactiveContext);
    }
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
  pending_evicted[start..].iter().for_each(|(rec, _)| remove_name_if_matches(by_name, &rec.state));
  ensure!(!duplicate, ScheduleError::DuplicateName);
  by_name.remove(name);
  Ok(())
}
enum RegisterKind {
  After(AfterTask, Duration),
  Repeat(RepeatSpec, Arc<RepeatControl>),
}
type RegisteredRepeat = Option<(Arc<Scheduler>, Option<(RepeatPlan, RepeatSpec, i64)>)>;
fn register_job(ctx: &Context, kind: RegisterKind, extra: Option<Box<JobExtra>>) -> Result<(Arc<JobState>, RegisteredRepeat), ScheduleError> {
  let (fiber, signal) = (ctx.fiber(), ctx.fiber().signal());
  ensure!(!signal.is_aborted() && is_fiber_live(fiber, ctx), ScheduleError::InactiveContext);
  let handle = RuntimeHandle::try_current().map_err(|_| ScheduleError::RuntimeUnavailable)?;
  let (fk, shard_idx, is_repeat) = (fiber_key_of(fiber, ctx), THREAD_SHARD_IDX.try_with(Cell::get).unwrap_or(0), matches!(kind, RegisterKind::Repeat(_, _)));
  let (mut kind_opt, mut extra_opt, mut signal_opt, mut fiber_meta_opt) = (Some(kind), extra, Some(signal), None::<(Arc<Scheduler>, Arc<FiberMeta>)>);
  loop {
    let has_name = extra_opt.as_deref().and_then(|e| e.name.as_ref()).is_some();
    fiber_meta_opt.take_if(|(s, _)| s.removed.load(Ordering::Acquire));
    let (sched_opt, shard) = if let Some((ms, _)) = &fiber_meta_opt {
      (Some(Arc::clone(ms)), Arc::clone(&ms.shards[shard_idx]))
    } else if is_repeat || has_name {
      let s = get_or_create_scheduler_for(&handle);
      let sh = Arc::clone(&s.shards[shard_idx]);
      (Some(s), sh)
    } else {
      (None, with_cached_sched(handle.id(), |s| Arc::clone(&s.shards[shard_idx])).unwrap_or_else(|| Arc::clone(&get_or_create_scheduler_for(&handle).shards[shard_idx])))
    };
    let (now, pending_ids, mut pending_evicted) = (Instant::now(), shard.take_pending_evictions(), Vec::new());
    let now_ms = shard.clock.now_ms_at(now);
    let locked_res = 'locked: {
      let mut by_name_guard = has_name.then(|| sched_opt.as_ref().map(|s| lock(&s.by_name))).flatten();
      let name_arc = by_name_guard.as_ref().and_then(|_| extra_opt.as_deref().and_then(|e| e.name.clone()));
      if let (Some(bn), Some(sched), Some(k)) = (&mut by_name_guard, &sched_opt, name_arc.as_deref())
        && bn.contains_key(k)
        && let Err(err) = check_and_evict_stale_name(sched, bn, k, &mut pending_evicted)
      {
        break 'locked Ok((Err(err), None, false, false));
      }
      let mut inner = lock(&shard.inner);
      if inner.removed {
        break 'locked Err(false);
      }
      inner.evict_ids(&pending_ids, &shard, &mut pending_evicted);
      let err = shard
        .draining
        .load(Ordering::Acquire)
        .then_some(ScheduleError::Draining)
        .or_else(|| (signal_opt.as_ref().is_none_or(AbortSignal::is_aborted) || !is_fiber_live(fiber, ctx)).then_some(ScheduleError::InactiveContext));
      if let Some(err) = err {
        break 'locked Ok((Err(err), None, !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token(), inner.active_driver.is_none() && inner.active_len == 0));
      }
      if fiber_meta_opt.is_none() && !inner.fibers.contains_key(&fk) && !inner.cached_fiber.as_ref().is_some_and(|(k, _)| *k == fk) {
        break 'locked Err(true);
      }
      let (body, after_delay) = match kind_opt.take() {
        Some(RegisterKind::After(task, delay)) => (JobBody::After(Some(task)), Some(delay)),
        Some(RegisterKind::Repeat(spec, ctrl)) => {
          (JobBody::Repeat(Box::new(RepeatBody { spec, ctrl, logical_deadline: None, repeat_deadline: None, backoff_override: None, schedule_epoch: 0 })), None)
        }
        None => return Err(ScheduleError::RuntimeUnavailable),
      };
      let (slot, state) = inner.insert_job(&shard, ctx.clone(), (fk, fiber_meta_opt.take().map(|(_, m)| m)), body, extra_opt.take(), signal_opt.take().unwrap_or_else(|| fiber.signal()));
      if state.signal.is_aborted() || !is_fiber_live(fiber, ctx) {
        state.suppress_removal_event();
        pending_evicted.extend(inner.terminal_evict_slot(slot, &shard, FLAG_CANCELLED | FLAG_FINISHED));
        let notify = !inner.needs_driver() && inner.active_driver.is_some() && inner.take_notify_token();
        break 'locked Ok((Err(ScheduleError::InactiveContext), None, notify, inner.active_driver.is_none() && inner.active_len == 0));
      }
      let (driver_gen, should_notify, ev, planned) = if let Some(delay) = after_delay {
        let (dg, notify, ev) = inner.schedule_after_or_evict(&shard, slot, now, now_ms, delay);
        (dg, notify, ev, None)
      } else {
        let drift_ms = shard.clock.drift_ms.load(Ordering::Acquire);
        let planned = inner.get_slot_mut(slot).and_then(|job| {
          let JobBody::Repeat(rb) = &job.body else { return None };
          let next = rb.spec.initial_next(now, now_ms, None);
          let plan = job.plan_repeat_body(&shard.clock, now, now_ms, next, false)?;
          let JobBody::Repeat(rb) = &job.body else { return None };
          Some((plan, rb.spec.clone(), drift_ms))
        });
        (None, false, planned.is_none().then(|| inner.terminal_evict_slot(slot, &shard, FLAG_FINISHED)).flatten(), planned)
      };
      if ev.is_none()
        && let (Some(bn), Some(key)) = (&mut by_name_guard, name_arc)
      {
        bn.insert(key, state.id);
      }
      pending_evicted.extend(ev);
      Ok((Ok((state, planned)), driver_gen, should_notify, driver_gen.is_none() && inner.active_driver.is_none() && inner.active_len == 0))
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
      shard.maybe_wake(sched_opt.as_ref(), driver_gen, should_notify);
    }
    let (state, repeat_plan) = ok?;
    return Ok((state, is_repeat.then(|| Ok((sched_opt.ok_or(ScheduleError::RuntimeUnavailable)?, repeat_plan))).transpose()?));
  }
}
fn schedule_after_job(ctx: &Context, task: AfterTask, delay: Duration, extra: Option<Box<JobExtra>>) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, RegisterKind::After(task, delay), extra).map(|(state, _)| TimerHandle(Some(state)))
}
fn schedule_repeat_job<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  ctx: &Context, spec: RepeatSpec, extra: Option<Box<JobExtra>>, task: T,
) -> Result<TimerHandle, ScheduleError> {
  let ctrl = Arc::new(RepeatControl { notify: Notify::new(), epoch: AtomicU64::new(0), deadline_ns: AtomicU64::new(NONE_DEADLINE_NS), in_flight: AtomicUsize::new(0) });
  let (state, reg) = register_job(ctx, RegisterKind::Repeat(spec, Arc::clone(&ctrl)), extra)?;
  if let Some((sched, Some((plan, initial_spec, init_drift)))) = reg {
    sched.active_tasks.fetch_add(1, Ordering::AcqRel);
    let guard = RepeatLoopGuard { sched: Arc::clone(&sched), state: Arc::clone(&state), running_cleared: true, cancelled: false };
    match ctx.fiber().task(repeat_loop(guard, ctx.clone(), (ctrl, initial_spec, plan, init_drift), task)) {
      Ok(tracked) => drop(sched.runtime.spawn(tracked)),
      Err(_) => {
        state.suppress_removal_event();
        sched.cancel_running_job(&state, state.id);
        sched.prune_if_idle();
        return Err(ScheduleError::InactiveContext);
      }
    }
  }
  Ok(TimerHandle(Some(state)))
}
fn validate_options(mut options: JobOptions) -> Result<Option<Box<JobExtra>>, ScheduleError> {
  ensure!(options.start_at_ms.zip(options.end_at_ms).is_none_or(|(s, e)| s <= e), ScheduleError::InvalidWindow);
  ensure!(!options.run_timeout.is_some_and(|d| d.is_zero()), ScheduleError::InvalidTimeout);
  ensure!(options.max_consecutive_failures != Some(0), ScheduleError::InvalidFailurePolicy);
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
    Box::new(JobExtra { name, group, opts: options })
  }))
}
impl Scheduler {
  fn shard_for_id(&self, id: u64) -> &Arc<Shard> {
    &self.shards[shard_index_from_id(id)]
  }
  fn job_by_id(&self, id: u64) -> Option<TimerHandle> {
    lock(&self.shard_for_id(id).inner).get_by_id(id).and_then(|(_, j)| j.state.is_active().then(|| TimerHandle(Some(Arc::clone(&j.state)))))
  }
  fn sum_shards(&self, f: impl Fn(&Shard) -> usize) -> usize {
    let mut sum = 0usize;
    self.for_each_shard_in_mask(self.used_shards.load(Ordering::Acquire), |_, shard| sum += f(shard));
    sum
  }
  fn now_on_runtime(&self) -> Instant {
    let _enter = (!RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.runtime_id)).then(|| self.runtime.enter());
    Instant::now()
  }
  fn mark_running(&self, state: &JobState) {
    (state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0).then(|| self.running_count.fetch_add(1, Ordering::AcqRel));
  }
  fn clear_running(&self, state: &JobState) -> u8 {
    let prev = state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    (prev & FLAG_RUNNING != 0 && self.running_count.fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.idle_notify.notify_waiters());
    prev
  }
  fn for_each_shard_in_mask(&self, mut mask: u32, mut f: impl FnMut(usize, &Arc<Shard>)) {
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      f(idx, &self.shards[idx]);
    }
  }
  fn for_each_group_shard(&self, mut f: impl FnMut(usize, &Arc<Shard>)) {
    self.for_each_shard_in_mask(self.used_shards.load(Ordering::Acquire), |idx, shard| {
      (shard.group_count.load(Ordering::Acquire) != 0).then(|| f(idx, shard));
    });
  }
  /// Strict lock order: `by_name` -> `shard.inner` (single lock acquisition of `by_name`).
  fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let (changed, shard, pending_evicted, should_notify) = {
      let mut by_name = lock(&self.by_name);
      let Some(&id) = by_name.get(name) else { return false };
      let shard = self.shard_for_id(id);
      let (pending_ids, mut pending_evicted) = (shard.take_pending_evictions(), Vec::new());
      let (changed, had_ev, should_notify) = {
        let mut inner = lock(&shard.inner);
        inner.evict_ids(&pending_ids, shard, &mut pending_evicted);
        let drained_empty = !pending_evicted.is_empty() && !inner.needs_driver();
        let (changed, ev, was_top) = inner
          .get_by_id(id)
          .filter(|(_, j)| j.state.is_active())
          .map(|(s, r)| {
            r.state.set_removal_reason(TimerRemovalReason::Cancelled);
            (s, r.state.mark_terminal(FLAG_CANCELLED, Some(shard)).0)
          })
          .map_or((false, None, false), |(slot, notify)| inner.evict_slot(slot, shard, true).map_or((notify, None, false), |(ev, top)| (notify, Some(ev), top)));
        let had_ev = ev.is_some();
        pending_evicted.extend(ev);
        (changed, had_ev, ((changed && (was_top || !inner.needs_driver())) || drained_empty) && inner.take_notify_token())
      };
      had_ev.then(|| by_name.remove(name));
      pending_evicted.iter().for_each(|(rec, _)| remove_name_if_matches(&mut by_name, &rec.state));
      (changed, shard, pending_evicted, should_notify)
    };
    pending_evicted.into_iter().for_each(|(JobRecord { state, ctx, body, .. }, sub)| {
      drop((sub, body));
      emit_removed(Some(self), None, &ctx, &state);
    });
    should_notify.then(|| shard.notify.notify_one());
    (shard.live_slots.load(Ordering::Acquire) == 0).then(|| self.prune_if_idle());
    changed
  }
  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let meta = lock(&self.fiber_meta).remove(&fiber_key);
    let mask = meta.as_ref().map_or_else(|| self.used_shards.load(Ordering::Acquire), |m| m.shard_mask.load(Ordering::Acquire));
    self.for_each_shard_in_mask(mask, |_, shard| {
      let (mut evicted, mut drop_metas) = (Vec::new(), [None, None]);
      shard.run_drained(Some(self), |shard, inner| {
        drop_metas[0] = inner.cached_fiber.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m);
        if let Some((head, len, meta)) = inner.fibers.remove(&fiber_key) {
          evicted.reserve(len);
          inner.evict_list_batch(shard, head, LIST_FIBER, true, false, &mut evicted);
          drop_metas[1] = Some(meta);
        }
        ((), None, None, !evicted.is_empty() && inner.active_driver.is_some() && inner.take_notify_token())
      });
      evicted.iter().for_each(|(r, _)| r.state.set_removal_reason(TimerRemovalReason::FiberDisposed));
      drop_evicted(Some(self), None, evicted);
      drop(drop_metas);
    });
    drop(meta);
    self.prune_if_idle();
  }
  fn cancel_group(self: &Arc<Self>, group: &str) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      total += shard.run_drained(Some(self), |shard, inner| {
        let Some((head, _)) = inner.groups.remove(group) else { return (0usize, None, None, false) };
        shard.group_count.fetch_sub(1, Ordering::AcqRel);
        let start = all_evicted.len();
        let uncount = inner.evict_list_batch(shard, head, LIST_GROUP, false, true, &mut all_evicted);
        (uncount, None, None, all_evicted.len() > start && inner.active_driver.is_some() && inner.take_notify_token())
      });
    });
    all_evicted.iter().for_each(|(r, _)| r.state.set_removal_reason(TimerRemovalReason::Cancelled));
    drop_evicted(Some(self), None, all_evicted);
    self.prune_if_idle();
    total
  }
  fn mutate_group(self: &Arc<Self>, group: &str, mut f: impl FnMut(&Shard, &mut ShardInner, usize) -> (bool, Option<u64>, bool, Option<EvictedJob>)) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      let (count, spawn_driver, should_notify) = {
        let mut inner = lock(&shard.inner);
        let (mut count, mut spawn_driver, mut should_notify, mut cur) = (0usize, None, false, inner.groups.get(group).map_or(NONE_SLOT, |&(h, _)| h));
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.slots.get(cur as usize)).flatten() {
          let (slot, next) = (cur as usize, j.links[LIST_GROUP].1);
          cur = next;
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
  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let shard = self.shard_for_id(job_id);
    let (_, evicted) = state.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
    let _ = self.clear_running(state);
    (!evicted).then(|| shard.remove_job_fast(job_id, true));
  }
  async fn wait_idle_inner(&self, timeout: Option<Duration>) -> bool {
    ret_if!(self.running_count.load(Ordering::Acquire) == 0, true);
    let wait_fut = async {
      loop {
        let mut notified = pin!(self.idle_notify.notified());
        notified.as_mut().enable();
        ret_if!(self.running_count.load(Ordering::Acquire) == 0);
        notified.await;
      }
    };
    if let Some(dur) = timeout {
      tokio::time::timeout(dur, wait_fut).await.is_ok()
    } else {
      wait_fut.await;
      true
    }
  }
  async fn drain_inner(self: &Arc<Self>, timeout: Option<Duration>) -> DrainOutcome {
    self.draining.store(true, Ordering::Release);
    self.shards.iter().for_each(|s| s.draining.store(true, Ordering::Release));
    self.drain_notify.notify_waiters();
    let mut all_evicted = Vec::new();
    for shard in &self.shards {
      shard.run_drained(Some(self), |shard, inner| {
        inner.immediate_triggers.clear();
        let mut cur = inner.active_head;
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.slots.get(cur as usize)).flatten() {
          let (slot, next) = (cur as usize, j.links[LIST_ACTIVE].1);
          if !j.state.has_flag(FLAG_RUNNING) {
            j.state.set_removal_reason(TimerRemovalReason::Drained);
            all_evicted.extend(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
          } else {
            j.body.repeat_ctrl().inspect(|c| c.signal_change());
            let _ = inner.heap_remove_slot(slot);
          }
          cur = next;
        }
        ((), None, None, inner.active_driver.is_some() && inner.take_notify_token())
      });
    }
    drop_evicted(Some(self), None, all_evicted);
    self.prune_if_idle();
    match (self.wait_idle_inner(timeout).await, self.running_count.load(Ordering::Acquire)) {
      (true, _) | (false, 0) => DrainOutcome::Idle,
      (false, remaining) => DrainOutcome::TimedOut { remaining },
    }
  }
  /// Strict global lock order: `SCHEDULERS` -> `Scheduler::by_name` -> `Scheduler::fiber_meta` -> `Shard::inner[0..SHARD_COUNT]`.
  fn prune_if_idle(self: &Arc<Self>) {
    let is_busy = || self.removed.load(Ordering::Acquire) || self.active_tasks.load(Ordering::Acquire) != 0 || self.sum_shards(|s| s.live_slots.load(Ordering::Acquire)) != 0;
    ret_if!(is_busy());
    let mut map = lock(&SCHEDULERS);
    ret_if!(is_busy());
    let (mut by_name, mut fiber_meta, mut guards) = (lock(&self.by_name), lock(&self.fiber_meta), Vec::with_capacity(SHARD_COUNT));
    for shard in &self.shards {
      let inner = lock(&shard.inner);
      ret_if!(inner.active_driver.is_some() || inner.active_len != 0);
      guards.push(inner);
    }
    ret_if!(self.active_tasks.load(Ordering::Acquire) != 0);
    let mut dropped_metas: Vec<_> = fiber_meta.drain().map(|(_, m)| m).collect();
    for inner in &mut guards {
      inner.heap.deadlines.clear();
      inner.heap.slots.clear();
      inner.immediate_triggers.clear();
      inner.groups.clear();
      inner.removed = true;
      dropped_metas.extend(inner.cached_fiber.take().map(|(_, m)| m));
    }
    by_name.clear();
    if map.get(&self.runtime_id).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.runtime_id);
      self.removed.store(true, Ordering::Release);
    }
    drop((guards, fiber_meta, by_name, map, dropped_metas));
  }
}
struct DriverDropGuard {
  sched: Arc<Scheduler>,
  shard_idx: usize,
  driver_gen: u64,
  disarmed: bool,
}
impl DriverDropGuard {
  fn release_locked(sched: &Arc<Scheduler>, shard: &Shard, inner: &mut ShardInner, driver_gen: u64) {
    if inner.active_driver == Some(driver_gen) {
      inner.active_driver = None;
      shard.has_driver.store(false, Ordering::SeqCst);
      sched.active_tasks.fetch_sub(1, Ordering::AcqRel);
    }
  }
}
impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    ret_if!(self.disarmed);
    let shard = &self.sched.shards[self.shard_idx];
    Self::release_locked(&self.sched, shard, &mut lock(&shard.inner), self.driver_gen);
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
  fn clear_running(&mut self) -> u8 {
    if !std::mem::replace(&mut self.running_cleared, true) { self.sched.clear_running(&self.state) } else { self.state.flags.load(Ordering::Acquire) }
  }
}
impl Drop for RepeatLoopGuard {
  fn drop(&mut self) {
    let _ = self.clear_running();
    if !self.state.has_flag(FLAG_EVICTED) {
      let shard = self.sched.shard_for_id(self.state.id);
      let _ = self.state.mark_terminal(if self.cancelled || self.state.is_cancelled() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED }, Some(shard));
      shard.remove_job_fast(self.state.id, false);
    }
    self.sched.active_tasks.fetch_sub(1, Ordering::AcqRel);
    self.sched.prune_if_idle();
  }
}
fn compute_next_repeat_schedule(spec: &mut RepeatSpec, state: &JobState, now: Instant, now_ms: i64, was_rescheduled: bool, due_deadline: Option<Instant>, cron_target_ms: Option<i64>) -> NextSchedule {
  let (misfire, buffer_one) = (state.opts().and_then(|o| o.misfire), state.overlap_policy() == OverlapPolicy::BufferOne);
  match spec {
    RepeatSpec::Every { period } => {
      let period = *period;
      let (delay, logical) = match (!was_rescheduled).then_some(due_deadline).flatten() {
        None => (period, now.checked_add(period)),
        Some(due) => match due.checked_add(period) {
          Some(next) if next > now => (next.saturating_duration_since(now), Some(next)),
          _ if buffer_one => (Duration::ZERO, Some(now)),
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
        },
      };
      NextSchedule::Delay { delay, logical }
    }
    RepeatSpec::Cron(cron_state) => {
      let policy = misfire.unwrap_or(MisfirePolicy::Skip);
      if !was_rescheduled
        && (policy == MisfirePolicy::FireOnceNow || buffer_one)
        && let Some(target) = cron_target_ms
      {
        return match cron_state.0.next_utc_millis_after(target).filter(|&ts| state.is_within_end_at(ts)) {
          None => NextSchedule::Evict,
          Some(next) if next <= now_ms => {
            cron_state.1 = now_ms;
            NextSchedule::Delay { delay: Duration::ZERO, logical: Some(now) }
          }
          Some(_) => NextSchedule::Cron(target),
        };
      }
      NextSchedule::Cron(match (was_rescheduled, policy) {
        (true, _) => now_ms,
        (false, MisfirePolicy::Burst) => cron_target_ms.unwrap_or(now_ms),
        (false, _) => cron_target_ms.map_or(now_ms, |t| t.max(now_ms)),
      })
    }
  }
}
fn prepare_after_dispatch_slot(inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool) -> (Option<OneshotDispatch>, bool, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else { return (None, false, None) };
  ret_if!(is_manual_trigger && check_cancelled_or_disposed(&job.state, &job.ctx), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED)));
  ret_if!(job.state.has_flag(FLAG_RUNNING), (None, false, None));
  if job.state.has_reached_max_runs() {
    job.state.set_removal_reason(TimerRemovalReason::MaxRuns);
    return (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED));
  }
  if !is_manual_trigger {
    let rearm = (!job.has_paused_rem && !job.remaining.is_zero())
      .then_some(job.remaining)
      .or_else(|| job.state.opts().and_then(|o| o.start_at_ms).filter(|&s| now_ms < s).map(|s| Duration::from_millis((s - now_ms) as u64)));
    if let Some(d) = rearm {
      let (h_idx, dl) = set_job_chunk(job, now, d);
      inner.apply_chunk_to_heap(slot, h_idx, dl);
      return (None, false, None);
    }
    ret_if!(!job.state.is_within_end_at(now_ms), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED)));
    (job.remaining, job.has_paused_rem) = (Duration::ZERO, false);
  }
  let JobBody::After(task_slot) = &mut job.body else { return (None, false, None) };
  let Some(task) = task_slot.take() else { return (None, false, None) };
  let scheduled_ms = if is_manual_trigger { now_ms } else { load_ts(&job.state.next_run_ms).unwrap_or(now_ms) };
  job.state.set_next_run_ms(None);
  let newly_running = job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0;
  let (run_number, state, ctx) = (job.state.record_run(now_ms), Arc::clone(&job.state), job.ctx.clone());
  is_manual_trigger.then(|| inner.heap_remove_slot(slot));
  let job_ctx = matches!(task, AfterTask::WithContext(_))
    .then(|| JobContext::new(&state, run_number, scheduled_ms, now_ms, is_manual_trigger, state.opts().and_then(|o| o.run_timeout).and_then(|d| now.checked_add(d))));
  (Some(OneshotDispatch { state, ctx, run_number, fire_time_ms: now_ms, is_manual_trigger, task, job_ctx }), newly_running, None)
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
  Backoff(Duration, u64),
  StopFinished,
}
fn poll_once_caught(cx: &mut std::task::Context<'_>, poll_once: &mut impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>) -> Poll<RunOutcome> {
  std::panic::catch_unwind(AssertUnwindSafe(|| poll_once(cx))).unwrap_or_else(|p| Poll::Ready(RunOutcome::Panicked(p)))
}
enum GuardedPoll<I> {
  Outcome(RunOutcome),
  Interrupt(I),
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
) -> GuardedPoll<I> {
  let res = 'poll: {
    if st.is_cancelled() || !is_context_live(task_ctx) {
      break 'poll GuardedPoll::Outcome(RunOutcome::Cancelled);
    }
    if let Some((d, _)) = timeout_at.filter(|&(_, dl)| Instant::now() >= dl) {
      break 'poll GuardedPoll::Outcome(RunOutcome::TimedOut(d));
    }
    job_ctx.filter(|_| sched.draining.load(Ordering::Acquire)).inspect(|c| c.cancel());
    if let Poll::Ready(out) = std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut poll_once))).await {
      return GuardedPoll::Outcome(out);
    }
    let mut notified = pin!(st.notify.get_or_init(|| Box::new(Notify::new())).notified());
    notified.as_mut().enable();
    fence(Ordering::SeqCst);
    if st.is_cancelled() || !is_context_live(task_ctx) {
      break 'poll GuardedPoll::Outcome(RunOutcome::Cancelled);
    }
    let (mut aborted, mut drain_notified) = (pin!(st.signal.aborted()), pin!(sched.drain_notify.notified()));
    if let Some(jctx) = job_ctx {
      drain_notified.as_mut().enable();
      sched.draining.load(Ordering::Acquire).then(|| jctx.cancel());
    }
    let mut timeout = pin!(async { if let Some((_, dl)) = timeout_at { tokio::time::sleep_until(dl).await } else { std::future::pending::<()>().await } });
    let mut register_only = true;
    std::future::poll_fn(|cx| {
      ret_if!(notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready(), Poll::Ready(GuardedPoll::Outcome(RunOutcome::Cancelled)));
      ret_if!(timeout_at.is_some_and(|_| timeout.as_mut().poll(cx).is_ready()), Poll::Ready(GuardedPoll::Outcome(RunOutcome::TimedOut(timeout_at.unwrap().0))));
      if let Some(jctx) = job_ctx
        && !jctx.is_cancelled()
        && (sched.draining.load(Ordering::Acquire) || drain_notified.as_mut().poll(cx).is_ready())
      {
        jctx.cancel();
        register_only = false;
      }
      if let Poll::Ready(ev) = poll_interrupt(cx) {
        return Poll::Ready(GuardedPoll::Interrupt(ev));
      }
      ret_if!(std::mem::take(&mut register_only), Poll::Pending);
      poll_once_caught(cx, &mut poll_once).map(GuardedPoll::Outcome)
    })
    .await
  };
  if matches!(res, GuardedPoll::Outcome(RunOutcome::Cancelled | RunOutcome::TimedOut(_))) {
    finish_cooperative_cancel(job_ctx, st.cancel_grace_period(), &mut poll_once).await;
  }
  res
}
async fn run_guarded_poll(
  sched: &Scheduler, st: &JobState, task_ctx: &Context, timeout_at: Option<(Duration, Instant)>, job_ctx: Option<&JobContext>, poll_once: impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>,
) -> RunOutcome {
  let timeout_at = timeout_at.or_else(|| st.opts().and_then(|o| o.run_timeout).and_then(|d| Instant::now().checked_add(d).map(|dl| (d, dl))));
  let GuardedPoll::Outcome(out) = run_guarded_poll_with_interrupt(sched, st, task_ctx, timeout_at, job_ctx, poll_once, |_| Poll::<std::convert::Infallible>::Pending).await;
  out
}
fn record_run_outcome(clock: &VirtualClock, ctx: &Context, state: &JobState, label: &str, run_number: u64, (started_at, ended_at): (Instant, Instant), outcome: RunOutcome) -> Option<Option<u64>> {
  ret_if!(matches!(outcome, RunOutcome::Cancelled), None);
  let (duration, ts_ms) = (ended_at.saturating_duration_since(started_at), clock.now_ms_at(ended_at));
  state.last_run_duration_ms.store(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX), Ordering::Release);
  let reason = match outcome {
    RunOutcome::Completed => {
      (state.consecutive_failures.load(Ordering::Relaxed) != 0).then(|| state.consecutive_failures.store(0, Ordering::Release));
      let _ = ctx.emit_with::<TimerCompletedEvent>(|| TimerCompletedPayload::new(state, ts_ms, run_number, duration));
      return (!state.is_cancelled()).then_some(None);
    }
    RunOutcome::Failed(err) => {
      ctx.report_error(err.clone());
      TimerFailureReason::Error(err.to_string())
    }
    RunOutcome::Panicked(payload) => {
      let err = CoreError::from_panic(payload, label);
      ctx.report_error(err.clone());
      TimerFailureReason::Panic(err.to_string())
    }
    RunOutcome::TimedOut(d) => {
      ctx.report_error(CoreError::Timeout { component: state.name().map(str::to_owned), phase: label.to_owned(), timeout_ms: Some(d.as_millis().min(u128::from(u64::MAX)) as u64) });
      TimerFailureReason::Timeout(d)
    }
    RunOutcome::Cancelled => unreachable!(),
  };
  state.error_count.fetch_add(1, Ordering::AcqRel);
  let streak = state.consecutive_failures.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
  state.last_error_at_ms.store(ts_ms, Ordering::Release);
  let _ = ctx.emit_with::<TimerFailedEvent>(|| TimerFailedPayload::new(state, ts_ms, run_number, duration, streak, reason));
  (!state.is_cancelled()).then_some(Some(streak))
}
fn eval_oneshot_outcome(clock: &VirtualClock, ctx: &Context, state: &JobState, run_number: u64, started_at: Instant, ended_at: Instant, outcome: RunOutcome) -> bool {
  let Some(err) = record_run_outcome(clock, ctx, state, "timer after", run_number, (started_at, ended_at), outcome) else { return false };
  state.set_removal_reason(if err.is_none() { TimerRemovalReason::Completed } else { TimerRemovalReason::FailureStopped });
  err.is_none()
}
fn spawn_pending_oneshot(
  sched: &Arc<Scheduler>, state: Arc<JobState>, ctx: Context, run_number: u64, timing: (Instant, Option<(Duration, Instant)>), job_ctx: Option<JobContext>, mut fut: TaskFuture,
) {
  let (started_at, timeout_at) = timing;
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));
  match ctx.fiber().task(async move {
    let mut g = CallbackExitGuard { sched: sched_clone, state: guard_state, ctx: task_ctx, completed_normally: false };
    let outcome = run_guarded_poll(&g.sched, &g.state, &g.ctx, timeout_at, job_ctx.as_ref(), |cx| fut.poll_outcome(cx)).await;
    g.completed_normally = eval_oneshot_outcome(&g.sched.clock, &g.ctx, &g.state, run_number, started_at, Instant::now(), outcome);
  }) {
    Ok(tracked) => drop(sched.runtime.spawn(tracked)),
    Err(_) => sched.cancel_running_job(&state, state.id),
  }
}
fn eval_repeat_disposition(clock: &VirtualClock, ctx: &Context, state: &JobState, label: &str, run_number: u64, times: (Instant, Instant), outcome: RunOutcome) -> Option<RepeatDisposition> {
  let Some(streak) = record_run_outcome(clock, ctx, state, label, run_number, times, outcome)? else { return Some(RepeatDisposition::Continue) };
  let opts = state.opts();
  let policy = opts.and_then(|o| o.failure_policy).unwrap_or(FailurePolicy::Continue);
  if matches!(policy, FailurePolicy::StopOnError) || opts.and_then(|o| o.max_consecutive_failures).is_some_and(|max| streak >= max) {
    state.set_removal_reason(TimerRemovalReason::FailureStopped);
    return Some(RepeatDisposition::StopFinished);
  }
  Some(match policy {
    FailurePolicy::Backoff { initial_delay, max_delay, multiplier } => {
      let base = initial_delay.min(max_delay);
      let delay = if multiplier <= 1 || base.is_zero() { base } else { (0..streak.saturating_sub(1).min(128)).fold(base, |d, _| d.saturating_mul(multiplier).min(max_delay)) };
      RepeatDisposition::Backoff(delay, streak)
    }
    _ => RepeatDisposition::Continue,
  })
}
enum RepeatWait {
  Ctrl,
  Abort,
  Sleep,
  Finished(RunOutcome),
}
async fn wait_repeat<'a, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  (sched, state, ctx): (&Scheduler, &JobState, &Context), ctrl: &'a RepeatControl, ctrl_notified: &mut Pin<&mut tokio::sync::futures::Notified<'a>>, aborted: &mut Pin<&mut impl Future<Output = ()>>,
  mut sleep: Option<&mut Pin<&mut tokio::time::Sleep>>, active_run: Option<&mut ActiveCancelOther<Fut>>,
) -> RepeatWait {
  let mut poll_ctrl_sleep = |cx: &mut std::task::Context<'_>| {
    ctrl_notified
      .as_mut()
      .poll(cx)
      .is_ready()
      .then_some(RepeatWait::Ctrl)
      .or_else(|| sleep.as_deref_mut().is_some_and(|s| s.as_mut().poll(cx).is_ready()).then_some(RepeatWait::Sleep))
      .map_or(Poll::Pending, Poll::Ready)
  };
  let res = if let Some(r) = active_run {
    match run_guarded_poll_with_interrupt(sched, state, ctx, r.timeout_at, r.job_ctx.as_ref(), |cx| r.fut.as_mut().poll(cx).map(IntoRunOutcome::into_run_outcome), poll_ctrl_sleep).await {
      GuardedPoll::Outcome(out) => return RepeatWait::Finished(out),
      GuardedPoll::Interrupt(w) => w,
    }
  } else {
    std::future::poll_fn(|cx| match poll_ctrl_sleep(cx) {
      Poll::Pending if aborted.as_mut().poll(cx).is_ready() => Poll::Ready(RepeatWait::Abort),
      other => other,
    })
    .await
  };
  if matches!(res, RepeatWait::Ctrl) {
    ctrl_notified.set(ctrl.notify.notified());
    ctrl_notified.as_mut().enable();
  }
  res
}
struct AllowAllRunGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  ctrl: Arc<RepeatControl>,
}
impl Drop for AllowAllRunGuard {
  fn drop(&mut self) {
    if self.ctrl.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
      self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
      if self.ctrl.in_flight.load(Ordering::SeqCst) > 0 {
        self.state.flags.fetch_or(FLAG_RUNNING, Ordering::Release);
      } else if self.state.flags.load(Ordering::SeqCst) & FLAG_STOPPED != 0 {
        self.ctrl.notify.notify_one();
      }
    }
    (self.sched.running_count.fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.sched.idle_notify.notify_waiters());
    self.sched.active_tasks.fetch_sub(1, Ordering::AcqRel);
    self.sched.prune_if_idle();
  }
}
fn apply_allow_all_backoff(sched: &Scheduler, state: &JobState, delay: Duration, streak: u64) {
  let shard = sched.shard_for_id(state.id);
  let mut inner = lock(&shard.inner);
  let Some((_, job)) = inner.get_mut_by_id(state.id) else { return };
  ret_if!(shard.draining.load(Ordering::Acquire) || job.state.is_cancelled() || job.state.has_flag(FLAG_FINISHED | FLAG_STOPPED) || !is_context_live(&job.ctx));
  let cur_streak = job.state.consecutive_failures.load(Ordering::Acquire);
  ret_if!(cur_streak == 0 || cur_streak > streak);
  if let JobBody::Repeat(rb) = &mut job.body {
    rb.spec.clear_cron_target();
  }
  let now = Instant::now();
  if !job.state.is_paused()
    && let Some(plan) = job.plan_repeat_body(&sched.clock, now, sched.clock.now_ms_at(now), NextSchedule::Delay { delay, logical: now.checked_add(delay) }, false)
  {
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.backoff_override = Some((plan.chunk, plan.target_ms));
      rb.signal_schedule_change();
    }
    return;
  }
  if job.state.is_paused() {
    (job.remaining, job.has_paused_rem) = (delay, true);
  } else {
    job.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
  }
  job.state.set_next_run_ms(None);
  if let JobBody::Repeat(rb) = &mut job.body {
    rb.clear_deadline_and_signal(&sched.clock);
  }
}
fn spawn_allow_all_run<Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  (sched, state, ctx, ctrl): (&Arc<Scheduler>, &Arc<JobState>, &Context, &Arc<RepeatControl>), label: &'static str, run_number: u64, (started_at, timeout_at): (Instant, Option<(Duration, Instant)>),
  job_ctx: Option<JobContext>, fut: Fut,
) -> bool {
  sched.active_tasks.fetch_add(1, Ordering::AcqRel);
  sched.running_count.fetch_add(1, Ordering::AcqRel);
  ctrl.in_flight.fetch_add(1, Ordering::AcqRel);
  state.flags.fetch_or(FLAG_RUNNING, Ordering::Release);
  let (guard, task_ctx) = (AllowAllRunGuard { sched: Arc::clone(sched), state: Arc::clone(state), ctrl: Arc::clone(ctrl) }, ctx.clone());
  ctx
    .fiber()
    .task(async move {
      let (g, mut fut) = (guard, pin!(fut));
      let out = run_guarded_poll(&g.sched, &g.state, &task_ctx, timeout_at, job_ctx.as_ref(), |cx| fut.as_mut().poll(cx).map(IntoRunOutcome::into_run_outcome)).await;
      match eval_repeat_disposition(&g.sched.clock, &task_ctx, &g.state, label, run_number, (started_at, Instant::now()), out) {
        Some(RepeatDisposition::StopFinished) => {
          g.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
          g.state.set_next_run_ms(None);
          g.ctrl.signal_change();
        }
        Some(RepeatDisposition::Backoff(delay, streak)) => apply_allow_all_backoff(&g.sched, &g.state, delay, streak),
        Some(RepeatDisposition::Continue) | None => {}
      }
    })
    .is_ok_and(|tracked| {
      sched.runtime.spawn(tracked);
      true
    })
}
fn cap_wall_clock_deadline(now: Instant, dl: Instant, is_wall_clock: bool) -> Instant {
  if is_wall_clock { now.checked_add(WALL_CLOCK_MAX_SLEEP_CHUNK).map_or(dl, |cap| dl.min(cap)) } else { dl }
}
struct ActiveCancelOther<Fut> {
  fut: Pin<Box<Fut>>,
  job_ctx: Option<JobContext>,
  run_number: u64,
  started_at: Instant,
  timeout_at: Option<(Duration, Instant)>,
  due_deadline: Option<Instant>,
  cron_target_ms: Option<i64>,
  was_cron_backoff: bool,
}
async fn cancel_active_run<Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(active_run: &mut Option<ActiveCancelOther<Fut>>, grace: Option<Duration>) -> bool {
  let Some(mut run) = active_run.take() else { return false };
  finish_cooperative_cancel(run.job_ctx.as_ref(), grace, &mut |cx| run.fut.as_mut().poll(cx).map(IntoRunOutcome::into_run_outcome)).await;
  true
}
async fn abort_if_cancelled<Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  state: &JobState, ctx: &Context, active_run: &mut Option<ActiveCancelOther<Fut>>, guard: &mut RepeatLoopGuard,
) -> bool {
  ret_if!(!check_cancelled_or_disposed(state, ctx), false);
  let _ = cancel_active_run(active_run, state.cancel_grace_period()).await;
  guard.cancelled = true;
  true
}
#[derive(Default)]
struct RepeatSync {
  exit: bool,
  stop_allow_all: bool,
  schedule_changed: bool,
  ctrl_anchor: Option<Instant>,
  manual_trigger: Option<(u64, i64)>,
}
fn sync_repeat_control(
  (sched, shard, state, ctrl): (&Scheduler, &Shard, &JobState, &RepeatControl), guard: &mut RepeatLoopGuard, spec: &mut RepeatSpec, cur: &mut RepeatPlan, epochs: (&mut u64, &mut u64),
  overlap: OverlapPolicy, has_active: bool,
) -> RepeatSync {
  let (local_epoch, local_schedule_epoch) = epochs;
  let (mut ev_opt, mut res) = (None, RepeatSync::default());
  {
    let mut inner = lock(&shard.inner);
    let Some((slot, job)) = inner.get_mut_by_id(state.id) else {
      return RepeatSync { exit: true, ..res };
    };
    let epoch_now = ctrl.epoch.load(Ordering::Acquire);
    if check_cancelled_or_disposed(&job.state, &job.ctx) {
      (guard.cancelled, res.exit) = (true, true);
      ev_opt = inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED);
    } else if !has_active && should_stop_repeat(&job.state, shard, None, true) {
      if overlap == OverlapPolicy::AllowAll {
        res.stop_allow_all = true;
      } else {
        (guard.cancelled, res.exit) = (false, true);
        ev_opt = inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED);
      }
    } else {
      if let JobBody::Repeat(rb) = &mut job.body
        && rb.schedule_epoch != *local_schedule_epoch
      {
        (res.schedule_changed, *local_schedule_epoch, *spec) = (true, rb.schedule_epoch, rb.spec.clone());
        if has_active {
          res.ctrl_anchor = rb.logical_deadline.take();
        } else {
          if let Some((dl, target_ms)) = rb.backoff_override.take() {
            (cur.chunk, cur.target_ms) = (dl, target_ms);
            rb.ctrl.set_deadline(&sched.clock, dl);
            job.state.set_next_run_ms(target_ms);
          } else {
            (cur.chunk, cur.target_ms) = (rb.ctrl.load_deadline(&sched.clock), load_ts(&job.state.next_run_ms));
          }
          (cur.logical, cur.rem) = (rb.logical_deadline, job.remaining);
        }
      }
      if job.trigger_pending > 0 && !job.state.has_reached_max_runs() {
        job.trigger_pending -= 1;
        if overlap != OverlapPolicy::AllowAll && !has_active {
          sched.mark_running(&job.state);
          guard.running_cleared = false;
        }
        let now_ms = sched.clock.now_ms_at(Instant::now());
        res.manual_trigger = Some((job.state.record_run(now_ms), now_ms));
      }
      *local_epoch = epoch_now.wrapping_sub(u64::from(job.trigger_pending > 0));
    }
  }
  if let Some(e) = ev_opt {
    drop_evicted(Some(sched), None, [e])
  }
  res
}
fn finish_repeat_run_locked(
  (sched, shard, state, ctrl): (&Scheduler, &Shard, &JobState, &RepeatControl), (guard, spec, cur): (&mut RepeatLoopGuard, &mut RepeatSpec, &mut RepeatPlan),
  (local_epoch, local_schedule_epoch): (&mut u64, &mut u64), (now, now_ms): (Instant, i64), (due_deadline, cron_target_ms): (Option<Instant>, Option<i64>), disposition: RepeatDisposition,
) -> bool {
  let mut ev_opt = None;
  let should_exit = 'done: {
    let mut inner = lock(&shard.inner);
    let _ = guard.clear_running();
    let Some((slot, job)) = inner.get_mut_by_id(state.id) else { break 'done true };
    let draining = shard.draining.load(Ordering::Acquire);
    if draining || check_cancelled_or_disposed(&job.state, &job.ctx) {
      draining.then(|| job.state.set_removal_reason(TimerRemovalReason::Drained));
      guard.cancelled = !draining;
      ev_opt = inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED);
      break 'done true;
    }
    let mut was_rescheduled = false;
    if let JobBody::Repeat(rb) = &mut job.body {
      if rb.schedule_epoch != *local_schedule_epoch {
        (was_rescheduled, *spec, *local_schedule_epoch) = (true, rb.spec.clone(), rb.schedule_epoch);
      }
      if matches!(disposition, RepeatDisposition::Backoff(_, _)) {
        spec.clear_cron_target();
        rb.spec.clear_cron_target();
      }
    }
    let has_pending = job.trigger_pending > 0;
    if job.state.is_paused() {
      if let JobBody::Repeat(rb) = &mut job.body {
        match (disposition, &rb.spec) {
          (RepeatDisposition::Backoff(d, _), _) => (job.remaining, job.has_paused_rem) = (d, true),
          (_, RepeatSpec::Every { period }) => (job.remaining, job.has_paused_rem) = (*period, true),
          _ => {}
        }
        rb.repeat_deadline = None;
      }
      job.state.set_next_run_ms(None);
      ctrl.set_deadline(&sched.clock, None);
      (cur.chunk, cur.rem) = (None, Duration::ZERO);
    } else {
      let next_sched = match disposition {
        RepeatDisposition::Backoff(delay, _) => NextSchedule::Delay { delay, logical: now.checked_add(delay) },
        _ => compute_next_repeat_schedule(spec, &job.state, now, now_ms, was_rescheduled, due_deadline, cron_target_ms),
      };
      let Some(plan) = job.plan_and_sync_spec(&sched.clock, now, now_ms, next_sched, spec) else {
        ev_opt = inner.terminal_evict_slot(slot, shard, FLAG_FINISHED);
        break 'done true;
      };
      *cur = plan;
    }
    *local_epoch = ctrl.epoch.load(Ordering::Acquire).wrapping_sub(u64::from(has_pending));
    false
  };
  if let Some(e) = ev_opt {
    drop_evicted(Some(sched), None, [e])
  }
  should_exit
}
fn handle_allow_all_invoke<Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  (sched, shard, state, ctx, ctrl): (&Arc<Scheduler>, &Shard, &Arc<JobState>, &Context, &Arc<RepeatControl>), (spec, cur): (&mut RepeatSpec, &mut RepeatPlan),
  (local_epoch, run_number, is_manual, started_at, timeout_at): (u64, u64, bool, Instant, Option<(Duration, Instant)>), (due_deadline, cron_target_ms): (Option<Instant>, Option<i64>),
  (job_ctx, invoked): (Option<JobContext>, StartInvoke<Fut>),
) -> Option<bool> {
  let (stop_after, sync_backoff) = match invoked {
    StartInvoke::Cancelled => return None,
    StartInvoke::Ready(fut) => {
      ret_if!(!spawn_allow_all_run((sched, state, ctx, ctrl), spec.label(), run_number, (started_at, timeout_at), job_ctx, fut), None);
      (false, None)
    }
    StartInvoke::Panicked(p) => match eval_repeat_disposition(&sched.clock, ctx, state, spec.label(), run_number, (started_at, Instant::now()), RunOutcome::Panicked(p))? {
      RepeatDisposition::StopFinished => (true, None),
      RepeatDisposition::Backoff(d, s) => (false, Some((d, s))),
      RepeatDisposition::Continue => (false, None),
    },
  };
  let now = Instant::now();
  let now_ms = sched.clock.now_ms_at(now);
  ret_if!(should_stop_repeat(state, shard, Some(now_ms), true) || stop_after, Some(true));
  if let Some((delay, streak)) = sync_backoff {
    apply_allow_all_backoff(sched, state, delay, streak);
    return Some(false);
  }
  ret_if!(is_manual || state.is_paused() || state.is_cancelled() || state.has_flag(FLAG_STOPPED) || ctrl.epoch.load(Ordering::Acquire) != local_epoch, Some(false));
  if matches!(spec, RepeatSpec::Cron(cs) if cs.1 == NONE_TS) {
    let mut inner = lock(&shard.inner);
    let (_, job) = inner.get_mut_by_id(state.id)?;
    if !job.state.is_paused() && !job.state.is_cancelled() && !job.state.has_flag(FLAG_STOPPED) && ctrl.epoch.load(Ordering::Acquire) == local_epoch {
      let next_sched = compute_next_repeat_schedule(spec, &job.state, now, now_ms, false, due_deadline, cron_target_ms);
      let Some(p) = job.plan_and_sync_spec(&sched.clock, now, now_ms, next_sched, spec) else { return Some(true) };
      *cur = p;
    }
  } else if !cur.advance_and_publish(spec, (state, &sched.clock, ctrl), (now, now_ms), (due_deadline, cron_target_ms)) {
    return Some(true);
  }
  Some(false)
}
async fn repeat_loop<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  mut guard: RepeatLoopGuard, ctx: Context, (ctrl, mut spec, mut cur, mut local_drift_ms): (Arc<RepeatControl>, RepeatSpec, RepeatPlan, i64), mut task: T,
) {
  let (sched, state) = (Arc::clone(&guard.sched), Arc::clone(&guard.state));
  let (shard, overlap) = (&sched.shards[shard_index_from_id(state.id)], state.overlap_policy());
  let (mut local_epoch, mut sched_epoch, mut carried_now) = (0u64, 0u64, None::<(Instant, i64)>);
  let (mut sleep, mut ctrl_notified, mut aborted) = (pin!(tokio::time::sleep_until(Instant::now())), pin!(ctrl.notify.notified()), pin!(state.signal.aborted()));
  ctrl_notified.as_mut().enable();
  let mut active_run: Option<ActiveCancelOther<Fut>> = None;
  let stop_or_clear = |cur: &mut RepeatPlan, has_active: bool, now_ms: Option<i64>, check_stopped: bool| -> Option<bool> {
    should_stop_repeat(&state, shard, now_ms, check_stopped).then(|| {
      if has_active {
        cur.clear();
        state.set_next_run_ms(None);
      }
      !has_active
    })
  };
  loop {
    ret_if!(abort_if_cancelled(&state, &ctx, &mut active_run, &mut guard).await);
    match stop_or_clear(&mut cur, active_run.is_some(), None, true) {
      Some(true) => break,
      Some(false) => local_epoch = ctrl.epoch.load(Ordering::Acquire),
      None => {}
    }
    let (mut is_manual_trigger, mut due_deadline, mut cron_target_ms, mut started_at_opt) = (false, None, None, None);
    let (mut run_number, mut scheduled_ms, mut fire_time_ms, mut finished_run) = (0u64, 0i64, 0i64, None);
    if ctrl.epoch.load(Ordering::Acquire) != local_epoch {
      carried_now = None;
      let sync = sync_repeat_control((&sched, shard, &state, &ctrl), &mut guard, &mut spec, &mut cur, (&mut local_epoch, &mut sched_epoch), overlap, active_run.is_some());
      if sync.stop_allow_all {
        break;
      }
      if sync.exit {
        let _ = cancel_active_run(&mut active_run, state.cancel_grace_period()).await;
        return;
      }
      if let Some((rn, now_ms)) = sync.manual_trigger {
        (is_manual_trigger, run_number, scheduled_ms, fire_time_ms) = (true, rn, now_ms, now_ms);
      }
      if let Some(run) = active_run.as_mut() {
        if is_manual_trigger {
          sync.schedule_changed.then(|| cur.clear());
          let _ = cancel_active_run(&mut active_run, state.cancel_grace_period()).await;
        } else {
          (run.due_deadline, run.cron_target_ms) = (None, None);
          let anchor = sync.ctrl_anchor.unwrap_or_else(Instant::now);
          cur.plan_active_next(&mut spec, (&state, shard, &ctrl), local_epoch, (anchor, sched.clock.now_ms_at(anchor)), true, (None, None));
        }
      }
    }
    if !is_manual_trigger {
      let (has_active, paused) = (active_run.is_some(), state.is_paused());
      let is_wall_clock = !paused && spec.is_wall_clock(state.opts());
      let (mut now, mut now_ms) = carried_now.take().filter(|_| !paused && !is_wall_clock).unwrap_or_else(|| {
        let n = Instant::now();
        if paused {
          (n, 0)
        } else if !is_wall_clock {
          (n, sched.clock.now_ms_at(n))
        } else {
          let (nms, drift) = sched.clock.resync_now_ms_at(n);
          if drift != local_drift_ms {
            local_drift_ms = drift;
            cur.realign_drift(&spec, &state, &sched.clock, &ctrl, (n, nms), !has_active);
          }
          (n, nms)
        }
      });
      let wait_dl = (!paused).then_some(cur.chunk).flatten();
      let should_wait = wait_dl.map_or_else(|| paused || has_active || ctrl.epoch.load(Ordering::Acquire) == local_epoch, |dl| has_active || dl > now);
      if !should_wait && wait_dl.is_none() {
        continue;
      }
      if should_wait {
        let sleep_opt = wait_dl.map(|dl| {
          sleep.as_mut().reset(cap_wall_clock_deadline(now, dl, is_wall_clock));
          &mut sleep
        });
        match wait_repeat((&sched, &state, &ctx), &ctrl, &mut ctrl_notified, &mut aborted, sleep_opt, active_run.as_mut()).await {
          RepeatWait::Finished(out) => finished_run = active_run.take().map(|r| (r, out)),
          RepeatWait::Abort => {
            state.set_removal_reason(TimerRemovalReason::FiberDisposed);
            let _ = cancel_active_run(&mut active_run, state.cancel_grace_period()).await;
            guard.cancelled = true;
            return;
          }
          RepeatWait::Ctrl => continue,
          RepeatWait::Sleep => {
            now = Instant::now();
            let Some(dl) = wait_dl else { continue };
            if (is_wall_clock && !has_active) || dl > now || state.is_paused() || ctrl.epoch.load(Ordering::Acquire) != local_epoch {
              continue;
            }
            now_ms = if is_wall_clock { sched.clock.resync_now_ms_at(now).0 } else { sched.clock.now_ms_at(now) };
          }
        }
      }
      if finished_run.is_none() {
        ret_if!(abort_if_cancelled(&state, &ctx, &mut active_run, &mut guard).await);
        match stop_or_clear(&mut cur, active_run.is_some(), None, true) {
          Some(true) => break,
          Some(false) => continue,
          None => {}
        }
        if ctrl.epoch.load(Ordering::Acquire) != local_epoch {
          continue;
        }
        let next_chunk = (!cur.rem.is_zero()).then_some(cur.rem).or_else(|| state.opts().and_then(|o| o.start_at_ms).filter(|&s| now_ms < s).map(|s| Duration::from_millis((s - now_ms) as u64)));
        if let Some(d) = next_chunk {
          cur.set_chunk(now, d, &sched.clock, &ctrl, !has_active);
          continue;
        }
        match stop_or_clear(&mut cur, active_run.is_some(), Some(now_ms), false) {
          Some(true) => break,
          Some(false) => continue,
          None => {}
        }
        if let RepeatSpec::Cron(cs) = &spec
          && cs.1 != NONE_TS
        {
          let rem_ms = cs.1.saturating_sub(now_ms);
          if rem_ms > 0 {
            cur.set_chunk(now, Duration::from_millis(rem_ms as u64), &sched.clock, &ctrl, !has_active);
            continue;
          }
          cron_target_ms = Some(cs.1);
        }
        (due_deadline, scheduled_ms, fire_time_ms) = (cur.logical.take().or(cur.chunk), cron_target_ms.or(cur.target_ms).unwrap_or(now_ms), now_ms);
        let had_active = active_run.is_some() && cancel_active_run(&mut active_run, state.cancel_grace_period()).await;
        if !had_active && overlap != OverlapPolicy::AllowAll {
          sched.mark_running(&state);
          guard.running_cleared = false;
        }
        (run_number, started_at_opt) = (state.record_run(now_ms), Some(now));
      }
    }
    let (run_number, started_at, outcome, was_cron_backoff) = if let Some((r, out)) = finished_run {
      (due_deadline, cron_target_ms) = (r.due_deadline, r.cron_target_ms);
      (r.run_number, r.started_at, out, r.was_cron_backoff)
    } else {
      let started_at = started_at_opt.unwrap_or_else(Instant::now);
      let timeout_at = state.opts().and_then(|o| o.run_timeout).and_then(|d| started_at.checked_add(d).map(|dl| (d, dl)));
      let job_ctx = T::NEEDS_CTX.then(|| JobContext::new(&state, run_number, scheduled_ms, fire_time_ms, is_manual_trigger, timeout_at.map(|(_, dl)| dl)));
      let invoked = start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || task.call(|| job_ctx.clone().expect("job_ctx")));
      if overlap == OverlapPolicy::AllowAll {
        let meta = (local_epoch, run_number, is_manual_trigger, started_at, timeout_at);
        match handle_allow_all_invoke((&sched, shard, &state, &ctx, &ctrl), (&mut spec, &mut cur), meta, (due_deadline, cron_target_ms), (job_ctx, invoked)) {
          Some(false) => continue,
          Some(true) => break,
          None => {
            guard.cancelled = true;
            return;
          }
        }
      }
      let out = match invoked {
        StartInvoke::Cancelled => RunOutcome::Cancelled,
        StartInvoke::Panicked(payload) => RunOutcome::Panicked(payload),
        StartInvoke::Ready(fut) if overlap == OverlapPolicy::CancelOther => {
          let was_cron_backoff = matches!(&spec, RepeatSpec::Cron(cs) if cs.1 == NONE_TS);
          active_run = Some(ActiveCancelOther { fut: Box::pin(fut), job_ctx, run_number, started_at, timeout_at, due_deadline, cron_target_ms, was_cron_backoff });
          if !(is_manual_trigger && cur.chunk.is_some() && !state.is_paused() && !state.has_flag(FLAG_STOPPED) && !shard.draining.load(Ordering::Acquire) && !state.has_reached_max_runs()) {
            cur.plan_active_next(&mut spec, (&state, shard, &ctrl), local_epoch, (started_at, sched.clock.now_ms_at(started_at)), false, (due_deadline, cron_target_ms));
          }
          continue;
        }
        StartInvoke::Ready(fut) => {
          let mut fut = pin!(fut);
          run_guarded_poll(&sched, &state, &ctx, timeout_at, job_ctx.as_ref(), |cx| fut.as_mut().poll(cx).map(IntoRunOutcome::into_run_outcome)).await
        }
      };
      (run_number, started_at, out, false)
    };
    let now = Instant::now();
    let disposition = eval_repeat_disposition(&sched.clock, &ctx, &state, spec.label(), run_number, (started_at, now), outcome);
    let now_ms = sched.clock.now_ms_at(now);
    if disposition.is_none() || should_stop_repeat(&state, shard, Some(now_ms), false) || matches!(disposition, Some(RepeatDisposition::StopFinished)) {
      guard.cancelled |= disposition.is_none();
      let _ = (state.mark_terminal(if disposition.is_none() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED }, Some(shard)), guard.clear_running());
      return;
    }
    let disposition = disposition.expect("disposition");
    let recovering_cron_backoff = was_cron_backoff || matches!(&spec, RepeatSpec::Cron(cs) if cs.1 == NONE_TS);
    if matches!(disposition, RepeatDisposition::Continue) && !recovering_cron_backoff && ctrl.epoch.load(Ordering::Acquire) == local_epoch && !state.is_paused() && !state.is_cancelled() {
      if !cur.advance_and_publish(&mut spec, (&state, &sched.clock, &ctrl), (now, now_ms), (due_deadline, cron_target_ms)) {
        let _ = (state.mark_terminal(FLAG_FINISHED, Some(shard)), guard.clear_running());
        return;
      }
      if ctrl.epoch.load(Ordering::Acquire) == local_epoch && guard.clear_running() & (FLAG_PAUSED | FLAG_CANCELLED) == 0 && ctrl.epoch.load(Ordering::Acquire) == local_epoch {
        carried_now = Some((now, now_ms));
        continue;
      }
    }
    let ep = (&mut local_epoch, &mut sched_epoch);
    ret_if!(finish_repeat_run_locked((&sched, shard, &state, &ctrl), (&mut guard, &mut spec, &mut cur), ep, (now, now_ms), (due_deadline, cron_target_ms), disposition));
  }
  if overlap == OverlapPolicy::AllowAll {
    state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
    state.set_next_run_ms(None);
    ctrl.set_deadline(&sched.clock, None);
    while ctrl.in_flight.load(Ordering::SeqCst) > 0 && !state.is_cancelled() && is_context_live(&ctx) {
      if matches!(wait_repeat::<std::future::Pending<()>, ()>((&sched, &state, &ctx), &ctrl, &mut ctrl_notified, &mut aborted, None, None).await, RepeatWait::Abort) {
        guard.cancelled = true;
        return;
      }
    }
    guard.cancelled |= state.is_cancelled() || !is_context_live(&ctx);
  }
}
async fn driver_loop(mut guard: DriverDropGuard) {
  let sched = Arc::clone(&guard.sched);
  let shard = &sched.shards[guard.shard_idx];
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let (mut dispatches, mut evicted_batch, mut pending_ids, mut inline_completed_ids) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
  loop {
    let mut notified = pin!(shard.notify.notified());
    notified.as_mut().enable();
    pending_ids.clear();
    shard.take_pending_evictions_into(&mut pending_ids);
    pending_ids.append(&mut inline_completed_ids);
    let mut inline_has_named = false;
    let (next_deadline, sleep_anchor, has_wall_clock) = {
      let mut inner = lock(&shard.inner);
      inner.evict_ids(&pending_ids, shard, &mut evicted_batch);
      let now = Instant::now();
      let now_ms = if inner.wall_clock_jobs != [0, 0] {
        let (nms, drift_ms) = sched.clock.resync_now_ms_at(now);
        if drift_ms != inner.applied_drift_ms {
          inner.applied_drift_ms = drift_ms;
          inner.realign_wall_clock_jobs(&sched.clock, now, nms);
        }
        nms
      } else {
        sched.clock.now_ms_at(now)
      };
      let mut newly_running_batch = 0usize;
      let mut push_dispatch = |inner: &mut ShardInner, evicted: &mut Vec<EvictedJob>, slot: usize, manual: bool| {
        let (d, nr, ev) = prepare_after_dispatch_slot(inner, shard, slot, now, now_ms, manual);
        newly_running_batch += usize::from(nr);
        evicted.extend(ev);
        dispatches.extend(d);
      };
      let mut next = None;
      if shard.draining.load(Ordering::Acquire) {
        inner.immediate_triggers.clear();
      } else {
        while let Some(job_id) = inner.immediate_triggers.pop_front() {
          if let Some((slot, job)) = inner.get_mut_by_id(job_id)
            && std::mem::take(&mut job.trigger_pending) != 0
          {
            push_dispatch(&mut inner, &mut evicted_batch, slot, true);
          }
        }
        while let Some((top_deadline, top_slot)) = inner.heap.deadlines.first().copied().zip(inner.heap.slots.first().copied()) {
          let slot = top_slot as usize;
          let Some(Slot::Occupied(job)) = inner.slots.get(slot) else {
            inner.heap_pop();
            continue;
          };
          let flags = job.state.flags.load(Ordering::Acquire);
          if (flags & FLAG_CANCELLED != 0) || (flags & FLAG_FINISHED == 0 && job.state.signal.is_aborted()) || !is_context_live(&job.ctx) {
            note_fiber_disposed(&job.state, &job.ctx);
            evicted_batch.extend(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
          } else if flags & FLAG_PAUSED != 0 {
            inner.heap_pop();
          } else if top_deadline > now {
            next = Some(top_deadline);
            break;
          } else {
            inner.heap_pop();
            (flags & FLAG_RUNNING == 0).then(|| push_dispatch(&mut inner, &mut evicted_batch, slot, false));
          }
        }
      }
      (newly_running_batch > 0).then(|| sched.running_count.fetch_add(newly_running_batch, Ordering::AcqRel));
      inner.driver_notified = false;
      (next, now, inner.wall_clock_jobs[0] > 0)
    };
    drop_evicted(Some(&sched), None, std::mem::take(&mut evicted_batch));
    let mut started_at = (!dispatches.is_empty()).then(Instant::now);
    for OneshotDispatch { state, ctx, run_number, fire_time_ms, is_manual_trigger, task, job_ctx } in dispatches.drain(..) {
      let mut fut_opt = None;
      let start = *started_at.get_or_insert_with(Instant::now);
      let ready_outcome = match start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || match task {
        AfterTask::ZeroArg(fut) => (None, None, fut),
        AfterTask::WithContext(factory) => {
          let jctx = job_ctx.expect("job_ctx");
          sched.draining.load(Ordering::Acquire).then(|| jctx.cancel());
          (state.opts().and_then(|o| o.run_timeout).and_then(|d| jctx.deadline().map(|dl| (d, dl))), Some(jctx.clone()), factory(jctx))
        }
      }) {
        StartInvoke::Cancelled => RunOutcome::Cancelled,
        StartInvoke::Panicked(payload) => RunOutcome::Panicked(payload),
        StartInvoke::Ready((timeout_at, job_ctx, mut fut)) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.poll_outcome(cx)))).await {
          Poll::Ready(outcome) => {
            fut_opt = Some(fut);
            outcome
          }
          Poll::Pending => {
            spawn_pending_oneshot(&sched, state, ctx, run_number, (start, timeout_at), job_ctx, fut);
            started_at = Some(Instant::now());
            continue;
          }
        },
      };
      let ended_at = Instant::now();
      let ok = eval_oneshot_outcome(&sched.clock, &ctx, &state, run_number, start, ended_at, ready_outcome);
      started_at = Some(ended_at);
      if !state.finish_oneshot(ok, shard, &sched) {
        inline_completed_ids.push(state.id);
        if state.name().is_some() {
          inline_has_named = true;
        } else {
          emit_removed(Some(&sched), Some(shard), &ctx, &state);
        }
      }
      drop(fut_opt);
    }
    if !inline_completed_ids.is_empty() && (next_deadline.is_none() || inline_has_named || inline_completed_ids.len() >= PENDING_EVICT_WAKE_THRESHOLD) {
      continue;
    }
    if let Some(deadline) = next_deadline {
      sleep.as_mut().reset(cap_wall_clock_deadline(sleep_anchor, deadline, has_wall_clock));
      std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
    } else if !shard.has_pending_evictions() && inline_completed_ids.is_empty() {
      let mut inner = lock(&shard.inner);
      if !inner.needs_driver() && !shard.has_pending_evictions() {
        DriverDropGuard::release_locked(&sched, shard, &mut inner, guard.driver_gen);
        guard.disarmed = true;
        drop(inner);
        if shard.has_pending_evictions.load(Ordering::SeqCst) {
          pending_ids.clear();
          shard.take_pending_evictions_into(&mut pending_ids);
          lock(&shard.inner).evict_ids(&pending_ids, shard, &mut evicted_batch);
          drop_evicted(Some(&sched), None, std::mem::take(&mut evicted_batch));
        }
        sched.prune_if_idle();
        return;
      }
      inner.driver_notified = false;
    }
  }
}
fn collect_active_list_into(out: &mut Vec<TimerHandle>, slots: &[Slot], mut cur: u32, list: usize, single_fiber: bool) {
  if single_fiber {
    let Some(Slot::Occupied(first)) = slots.get(cur as usize) else { return };
    ret_if!(first.state.signal.is_aborted());
  }
  while cur != NONE_SLOT {
    let Some(Slot::Occupied(j)) = slots.get(cur as usize) else { break };
    if if single_fiber { !j.state.has_flag(FLAG_CANCELLED | FLAG_FINISHED) } else { j.state.is_active() } {
      out.push(TimerHandle(Some(Arc::clone(&j.state))));
    }
    cur = j.links[list].1;
  }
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
fn apply_cron_options(cron: CronSchedule, _extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  Ok(cron)
}
#[derive(Clone, Copy)]
enum ScheduleMode {
  Debounce,
  Throttle { trailing: bool },
}
struct ScheduledState<T> {
  disposed: bool,
  pending_arg: Option<T>,
  pending_timer: Option<TimerHandle>,
  timer_gen: u64,
  last_run: Option<Instant>,
  abort_sub: Option<AbortSubscription>,
}
struct ScheduledInner<T> {
  ctx: Context,
  signal: AbortSignal,
  delay: Duration,
  mode: ScheduleMode,
  disposed: AtomicBool,
  callback: Arc<dyn Fn(T) + Send + Sync>,
  state: Mutex<ScheduledState<T>>,
}
impl<T: Send + 'static> ScheduledInner<T> {
  fn new(ctx: &Context, delay: Duration, mode: ScheduleMode, callback: Arc<dyn Fn(T) + Send + Sync>) -> Arc<Self> {
    let signal = ctx.fiber().signal();
    let live = !signal.is_aborted() && is_context_live(ctx);
    let inner = Arc::new(Self {
      ctx: ctx.clone(),
      signal: signal.clone(),
      delay,
      mode,
      disposed: AtomicBool::new(!live),
      callback,
      state: Mutex::new(ScheduledState { disposed: !live, pending_arg: None, pending_timer: None, timer_gen: 0, last_run: None, abort_sub: None }),
    });
    if live {
      let weak = Arc::downgrade(&inner);
      let sub = signal.on_abort_scoped(move || {
        if let Some(i) = weak.upgrade() {
          i.dispose_inner();
        }
      });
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
    (st.disposed, st.timer_gen) = (true, st.timer_gen.wrapping_add(1));
    (st.pending_timer.take(), st.pending_arg.take(), st.abort_sub.take())
  }
  fn dispose_inner(&self) {
    Self::finish_drop(self.dispose_locked(&mut lock(&self.state)));
  }
  fn finish_drop((old_timer, old_arg, old_sub): (Option<TimerHandle>, Option<T>, Option<AbortSubscription>)) {
    old_timer.inspect(TimerHandle::cancel);
    drop((old_arg, old_sub));
  }
  fn arm_timer(self: &Arc<Self>, st: &mut ScheduledState<T>, delay: Duration, reschedule: bool) {
    ret_if!(st.pending_timer.as_ref().is_some_and(|h| if reschedule { h.reschedule(TimerSchedule::After(delay)).is_ok() } else { h.is_active() }));
    (st.pending_timer, st.timer_gen) = (None, st.timer_gen.wrapping_add(1));
    let (timer_gen, inner) = (st.timer_gen, Arc::clone(self));
    let handle = TimerService.after_in(&self.ctx, delay, async move {
      let arg = {
        let mut st = lock(&inner.state);
        (!st.disposed && st.timer_gen == timer_gen)
          .then(|| {
            st.pending_timer = None;
            matches!(inner.mode, ScheduleMode::Throttle { .. }).then(|| st.last_run = Some(Instant::now()));
            st.pending_arg.take()
          })
          .flatten()
      };
      if let Some(a) = arg {
        (inner.callback)(a)
      }
    });
    st.pending_timer = handle.is_active().then_some(handle);
  }
  fn call(self: &Arc<Self>, arg: T) {
    ret_if!(self.disposed.load(Ordering::Acquire));
    let to_drop = {
      let mut st = lock(&self.state);
      if st.disposed || !self.is_live() {
        self.dispose_locked(&mut st)
      } else {
        let arm = match self.mode {
          ScheduleMode::Debounce => Some((self.delay, true)),
          ScheduleMode::Throttle { trailing } => {
            let now = Instant::now();
            let rem = st.last_run.map_or(Duration::ZERO, |last| self.delay.saturating_sub(now.saturating_duration_since(last)));
            if rem.is_zero() {
              (st.last_run, st.timer_gen) = (Some(now), st.timer_gen.wrapping_add(1));
              let drop_items = (st.pending_timer.take(), st.pending_arg.take(), None);
              drop(st);
              Self::finish_drop(drop_items);
              (self.callback)(arg);
              return;
            }
            trailing.then_some((rem, false))
          }
        };
        if let Some((delay, resched)) = arm {
          let prev = st.pending_arg.replace(arg);
          self.arm_timer(&mut st, delay, resched);
          (None, prev, None)
        } else {
          (None, Some(arg), None)
        }
      }
    };
    Self::finish_drop(to_drop);
  }
}
/// Cloneable, fiber-scoped handle returned by [`TimerService::debounce_in`] and [`TimerService::throttle_in`].
pub struct ScheduledHandle<T> {
  inner: Arc<ScheduledInner<T>>,
}
impl<T> Clone for ScheduledHandle<T> {
  #[inline]
  fn clone(&self) -> Self {
    Self { inner: Arc::clone(&self.inner) }
  }
}
impl<T: Send + 'static> fmt::Debug for ScheduledHandle<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ScheduledHandle").field("delay", &self.inner.delay).field("disposed", &self.is_disposed()).finish()
  }
}
impl<T: Send + 'static> ScheduledHandle<T> {
  /// Triggers the debounced or throttled callback with `arg`. No-op once disposed.
  #[inline]
  pub fn call(&self, arg: T) {
    self.inner.call(arg);
  }
  /// Cancels any pending timer, drops buffered arguments, and marks this handle disposed.
  #[inline]
  pub fn cancel(&self) {
    self.inner.dispose_inner();
  }
  /// Alias for [`Self::cancel`].
  #[inline]
  pub fn dispose(&self) {
    self.cancel();
  }
  /// Returns `true` if this handle or its owning fiber has been disposed.
  #[inline]
  pub fn is_disposed(&self) -> bool {
    self.inner.disposed.load(Ordering::Acquire) || !self.inner.is_live()
  }
}
macro_rules! timer_schedule_fns {
  (repeat $( $(#[$m:meta])* $name:ident ( $arg:ident : $aty:ty, [ $($fn_ty:tt)+ ], $wrap:ident ) => $spec:expr ),* $(,)?) => {
    $( $(#[$m])* pub fn $name<F: $($fn_ty)+ + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, $arg: $aty, task: F) -> TimerHandle {
      schedule_repeat_job(ctx, $spec, None, $wrap(task)).unwrap_or(TimerHandle(None))
    } )*
  };
  (opts $( $(#[$m:meta])* $name:ident < $( $gen:ident : $bound:path ),* > ( [ $($fn_ty:tt)+ ], $out:ty, $wrap:ident, |$t:ident| $after:expr ) ),* $(,)?) => {
    $( $(#[$m])* pub fn $name<F: $($fn_ty)+ + Send + 'static, Fut: Future<Output = $out> + Send + 'static $(, $gen: $bound + Send + 'static)*>(
      &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
    ) -> Result<TimerHandle, ScheduleError> {
      Self::schedule_inner(ctx, schedule, options, $wrap(task), |mut $t| $after)
    } )*
  };
}
macro_rules! service_delegators {
  ($( $(#[$m:meta])* $fn_name:ident ( $( $arg:ident : $aty:ty ),* ) -> $ret:ty : $default:expr => |$s:ident| $body:expr ),* $(,)?) => {
    $( $(#[$m])* pub fn $fn_name(&self $(, $arg : $aty)*) -> $ret { current_scheduler().map_or($default, |$s| $body) } )*
  };
  (async $( $fn_name:ident ( $( $arg:ident : $aty:ty ),* ) -> $ret:ty : $default:expr => |$s:ident| $body:expr ),* $(,)?) => {
    $( pub async fn $fn_name(&self $(, $arg : $aty)*) -> $ret { if let Some($s) = current_scheduler() { $body.await } else { $default } } )*
  };
}
/// Stateless `"std:timer"` service delegating to a fiber-sharded per-runtime Tokio timer scheduler.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  /// Creates a fiber-scoped debounced handle that invokes `callback` with the latest argument after `delay` of inactivity.
  pub fn debounce_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, callback: F) -> ScheduledHandle<T> {
    ScheduledHandle { inner: ScheduledInner::new(ctx, delay, ScheduleMode::Debounce, Arc::new(callback)) }
  }
  /// Creates a fiber-scoped throttled handle that executes immediately on the leading edge and optionally runs one trailing call per `delay` window.
  pub fn throttle_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, trailing: bool, callback: F) -> ScheduledHandle<T> {
    ScheduledHandle { inner: ScheduledInner::new(ctx, delay, ScheduleMode::Throttle { trailing }, Arc::new(callback)) }
  }
  pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
    schedule_after_job(ctx, AfterTask::ZeroArg(TaskFuture::Infallible(Box::pin(task))), delay, None).unwrap_or(TimerHandle(None))
  }
  /// Schedules a one-shot timer job that receives a [`JobContext`] for metadata and cooperative cancellation.
  pub fn after_in_with_context<F: FnOnce(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: F) -> TimerHandle {
    schedule_after_job(ctx, AfterTask::WithContext(Box::new(move |jctx| TaskFuture::Infallible(Box::pin(task(jctx))))), delay, None).unwrap_or(TimerHandle(None))
  }
  timer_schedule_fns!(
    repeat
    every_in(period: Duration, [FnMut() -> Fut], ZeroArgTask) => RepeatSpec::Every { period: period.max(MIN_INTERVAL) },
    /// Schedules a repeating interval timer job that receives a [`JobContext`] on each execution.
    every_in_with_context(period: Duration, [FnMut(JobContext) -> Fut], CtxTask) => RepeatSpec::Every { period: period.max(MIN_INTERVAL) },
    cron_in(schedule: CronSchedule, [FnMut() -> Fut], ZeroArgTask) => RepeatSpec::Cron(Box::new((schedule, NONE_TS))),
    /// Schedules a repeating cron timer job that receives a [`JobContext`] on each execution.
    cron_in_with_context(schedule: CronSchedule, [FnMut(JobContext) -> Fut], CtxTask) => RepeatSpec::Cron(Box::new((schedule, NONE_TS))),
  );
  fn schedule_inner<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: T, wrap_after: impl FnOnce(T) -> AfterTask,
  ) -> Result<TimerHandle, ScheduleError> {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_after_job(ctx, wrap_after(task), delay, extra),
      TimerSchedule::Every(period) => schedule_repeat_job(ctx, RepeatSpec::Every { period: period.max(MIN_INTERVAL) }, extra, task),
      TimerSchedule::Cron(cron) => schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new((apply_cron_options(cron, extra.as_deref())?, NONE_TS))), extra, task),
    }
  }
  timer_schedule_fns!(
    opts
    schedule_in<>([FnMut() -> Fut], (), ZeroArgTask, |t| AfterTask::ZeroArg(TaskFuture::Infallible(Box::pin(async move { (t.0)().await })))),
    /// Schedules an infallible timer job with options that receives a [`JobContext`] on each execution.
    schedule_in_with_context<>([FnMut(JobContext) -> Fut], (), CtxTask, |t| AfterTask::WithContext(Box::new(move |jctx| TaskFuture::Infallible(Box::pin(async move { (t.0)(jctx).await }))))),
    try_schedule_in<E: Into<CoreError>>([FnMut() -> Fut], Result<(), E>, ZeroArgTask, |t| AfterTask::ZeroArg(TaskFuture::Fallible(Box::pin(async move { (t.0)().await.map_err(Into::into) })))),
    /// Schedules a fallible timer job with options that receives a [`JobContext`] on each execution.
    try_schedule_in_with_context<E: Into<CoreError>>([FnMut(JobContext) -> Fut], Result<(), E>, CtxTask, |t| AfterTask::WithContext(Box::new(move |jctx| TaskFuture::Fallible(Box::pin(async move { (t.0)(jctx).await.map_err(Into::into) }))))),
  );
  service_delegators!(
    job(id: u64) -> Option<TimerHandle>: None => |s| (id != 0).then(|| s.job_by_id(id)).flatten(),
    job_by_name(name: &str) -> Option<TimerHandle>: None => |s| lock(&s.by_name).get(name).copied().and_then(|id| s.job_by_id(id)),
    /// Returns `true` if an active timer job with the given name exists on the current Tokio runtime.
    has_job(name: &str) -> bool: false => |s| lock(&s.by_name).get(name).copied().is_some_and(|id| lock(&s.shard_for_id(id).inner).get_by_id(id).is_some_and(|(_, j)| j.state.is_active())),
    /// Cancels the active timer job registered under `name`, returning `true` if a job was found and cancelled.
    cancel_by_name(name: &str) -> bool: false => |s| s.cancel_by_name(name),
    reschedule_by_name(name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError>: Ok(false) => |s| lock(&s.by_name).get(name).copied().map_or(Ok(false), |id| s.shard_for_id(id).reschedule_job(Some(&s), id, schedule, true)),
    pause_group(group: &str) -> usize: 0 => |s| { let now = s.now_on_runtime(); s.mutate_group(group, |shard, inner, slot| { let (p, top) = shard.pause_slot_locked(inner, slot, now); (p, None, p && top && inner.take_notify_token(), None) }) },
    resume_group(group: &str) -> usize: 0 => |s| { let now = s.now_on_runtime(); let now_ms = s.clock.now_ms_at(now); s.mutate_group(group, |shard, inner, slot| shard.resume_slot_locked(inner, slot, now, now_ms).map_or((false, None, false, None), |(dg, n, ev)| (true, dg, n, ev))) },
    cancel_group(group: &str) -> usize: 0 => |s| s.cancel_group(group),
    active_count() -> usize: 0 => |s| s.sum_shards(|sh| sh.active_count.load(Ordering::Acquire)),
    jobs() -> Vec<TimerHandle>: Vec::new() => |s| Self::collect_jobs(&s, s.used_shards.load(Ordering::Acquire), s.sum_shards(|sh| sh.active_count.load(Ordering::Acquire)), |shard, out| {
      ret_if!(shard.live_slots.load(Ordering::Acquire) == 0 && !shard.has_pending_evictions());
      shard.run_drained(Some(&s), |_, inner| { collect_active_list_into(out, &inner.slots, inner.active_head, LIST_ACTIVE, false); ((), None, None, false) });
    }),
    jobs_in(ctx: &Context) -> Vec<TimerHandle>: Vec::new() => |s| {
      let (used, fk) = (s.used_shards.load(Ordering::Acquire), fiber_key_of(ctx.fiber(), ctx));
      let mask = if used.is_power_of_two() { used } else { lock(&s.fiber_meta).get(&fk).map_or(0, |m| m.shard_mask.load(Ordering::Acquire)) & used };
      Self::collect_jobs(&s, mask, 0, |shard, out| {
        ret_if!(shard.live_slots.load(Ordering::Acquire) == 0);
        let inner = lock(&shard.inner);
        if let Some(&(head, len, _)) = inner.fibers.get(&fk) { out.reserve(len); collect_active_list_into(out, &inner.slots, head, LIST_FIBER, true); }
      })
    },
    jobs_in_group(group: &str) -> Vec<TimerHandle>: Vec::new() => |s| Self::collect_jobs(&s, s.used_shards.load(Ordering::Acquire), 0, |shard, out| {
      ret_if!(shard.group_count.load(Ordering::Acquire) == 0);
      let inner = lock(&shard.inner);
      if let Some(&(head, len)) = inner.groups.get(group) { out.reserve(len); collect_active_list_into(out, &inner.slots, head, LIST_GROUP, false); }
    }),
    #[doc(hidden)]
    __test_shift_wall_clock_ms(delta_ms: i64) -> (): () => |s| { s.clock.test_wall_offset_ms.fetch_add(delta_ms, Ordering::AcqRel); },
    #[doc(hidden)]
    __test_group_map_len() -> usize: 0 => |s| {
      let mut names = FastSet::default();
      s.for_each_group_shard(|_, shard| names.extend(lock(&shard.inner).groups.keys().cloned()));
      names.len()
    },
  );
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
  service_delegators!(
    async
    wait_idle(timeout: Option<Duration>) -> bool: true => |s| s.wait_idle_inner(timeout),
    drain(timeout: Option<Duration>) -> DrainOutcome: DrainOutcome::Idle => |s| s.drain_inner(timeout),
  );
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
