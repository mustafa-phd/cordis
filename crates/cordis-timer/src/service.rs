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

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, EventKey, FastMap, FastSet, FiberState, Service, SyncMode};
use tokio::runtime::{Handle as RuntimeHandle, Id as RuntimeId};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::CronSchedule;
#[cfg(feature = "cron-tz")]
use crate::{CronTimeZone, DstPolicy};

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

#[inline]
fn current_shard_idx() -> usize {
  THREAD_SHARD_IDX.try_with(Cell::get).unwrap_or(0)
}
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
  Some(atom.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS)
}
#[inline]
fn store_duration_ms(atom: &AtomicI64, d: Duration) {
  atom.store(i64::try_from(d.as_millis()).unwrap_or(i64::MAX), Ordering::Release);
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
fn cached_scheduler_for(id: RuntimeId) -> Option<Arc<Scheduler>> {
  with_cached_sched(id, Arc::clone)
}
#[inline]
fn cached_shard_for(id: RuntimeId, shard_idx: usize) -> Option<Arc<Shard>> {
  with_cached_sched(id, |s| Arc::clone(&s.shards[shard_idx]))
}
#[inline]
fn cache_scheduler(id: RuntimeId, sched: &Arc<Scheduler>) {
  let _ = CACHED_SCHED.try_with(|cell| *cell.borrow_mut() = Some((id, Arc::clone(sched))));
}
#[inline]
fn get_or_create_shard_for(handle: &RuntimeHandle, shard_idx: usize) -> Arc<Shard> {
  cached_shard_for(handle.id(), shard_idx).unwrap_or_else(|| Arc::clone(&get_or_create_scheduler_for(handle).shards[shard_idx]))
}
#[inline]
fn delay_to_ms(d: Duration) -> Option<i64> {
  d.as_secs().checked_mul(1_000).and_then(|ms| ms.checked_add(if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_millis()) })).and_then(|ms| i64::try_from(ms).ok())
}
#[inline]
fn active_handle(j: &JobRecord) -> Option<TimerHandle> {
  j.state.is_active().then(|| TimerHandle(Some(Arc::clone(&j.state))))
}
#[inline]
fn clear_cron_target(spec: &mut RepeatSpec) {
  if let RepeatSpec::Cron(cs) = spec {
    cs.next_target_ms = NONE_TS;
  }
}
#[inline]
fn report_timeout(ctx: &Context, state: &JobState, label: &str, timeout: Duration) {
  ctx.report_error(CoreError::Timeout { component: state.name().map(str::to_owned), phase: label.to_owned(), timeout_ms: Some(timeout.as_millis().min(u128::from(u64::MAX)) as u64) });
}
#[inline]
const fn shard_index_from_id(id: u64) -> usize {
  ((id >> SLOT_BITS) & SHARD_MASK_U64) as usize
}
#[inline]
const fn encode_job_id(seq: u64, shard_idx: usize, low_slot: u64) -> u64 {
  (seq << SEQ_SHIFT) | (((shard_idx as u64) & SHARD_MASK_U64) << SLOT_BITS) | (low_slot & SLOT_MASK)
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
  #[inline]
  const fn from_u8(v: u8) -> Option<Self> {
    match v {
      1 => Some(Self::Completed),
      2 => Some(Self::Cancelled),
      3 => Some(Self::FiberDisposed),
      4 => Some(Self::MaxRuns),
      5 => Some(Self::FailureStopped),
      6 => Some(Self::Drained),
      _ => None,
    }
  }
}

/// Payload emitted by [`TimerStartedEvent`] when a timer job begins executing a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerStartedPayload {
  pub job_id: u64,
  pub name: Option<Arc<str>>,
  pub group: Option<Arc<str>>,
  pub kind: TimerKind,
  pub run_number: u64,
  pub timestamp_ms: i64,
  pub is_manual_trigger: bool,
}

/// Payload emitted by [`TimerCompletedEvent`] when a timer job run completes successfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerCompletedPayload {
  pub job_id: u64,
  pub name: Option<Arc<str>>,
  pub group: Option<Arc<str>>,
  pub kind: TimerKind,
  pub run_number: u64,
  pub timestamp_ms: i64,
  pub duration: Duration,
}

/// Payload emitted by [`TimerFailedEvent`] when a timer job run fails with an error, panic, or timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerFailedPayload {
  pub job_id: u64,
  pub name: Option<Arc<str>>,
  pub group: Option<Arc<str>>,
  pub kind: TimerKind,
  pub run_number: u64,
  pub timestamp_ms: i64,
  pub duration: Duration,
  pub consecutive_failures: u64,
  pub reason: TimerFailureReason,
}

/// Payload emitted by [`TimerRemovedEvent`] when a timer job reaches a terminal state and leaves the scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerRemovedPayload {
  pub job_id: u64,
  pub name: Option<Arc<str>>,
  pub group: Option<Arc<str>>,
  pub kind: TimerKind,
  pub runs: u64,
  pub timestamp_ms: i64,
  pub reason: TimerRemovalReason,
}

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

#[inline]
fn emit_lifecycle<E: EventKey<Mode = SyncMode>>(ctx: &Context, make_payload: impl FnOnce() -> E::Payload) {
  let _ = ctx.emit_with::<E>(make_payload);
}
#[inline]
fn emit_started(ctx: &Context, state: &JobState, run_number: u64, timestamp_ms: i64, is_manual_trigger: bool) {
  emit_lifecycle::<TimerStartedEvent>(ctx, || TimerStartedPayload {
    job_id: state.id,
    name: state.name_arc(),
    group: state.group_arc(),
    kind: state.kind(),
    run_number,
    timestamp_ms,
    is_manual_trigger,
  });
}
#[inline]
fn emit_completed(ctx: &Context, state: &JobState, run_number: u64, timestamp_ms: i64, duration: Duration) {
  emit_lifecycle::<TimerCompletedEvent>(ctx, || TimerCompletedPayload { job_id: state.id, name: state.name_arc(), group: state.group_arc(), kind: state.kind(), run_number, timestamp_ms, duration });
}
#[inline]
fn emit_failed(ctx: &Context, state: &JobState, run_number: u64, timestamp_ms: i64, duration: Duration, consecutive_failures: u64, make_reason: impl FnOnce() -> TimerFailureReason) {
  emit_lifecycle::<TimerFailedEvent>(ctx, || TimerFailedPayload {
    job_id: state.id,
    name: state.name_arc(),
    group: state.group_arc(),
    kind: state.kind(),
    run_number,
    timestamp_ms,
    duration,
    consecutive_failures,
    reason: make_reason(),
  });
}
#[inline]
fn emit_removed(sched_opt: Option<&Scheduler>, ctx: &Context, state: &JobState) {
  if let Some(reason) = state.try_claim_removal_reason() {
    emit_lifecycle::<TimerRemovedEvent>(ctx, || TimerRemovedPayload {
      job_id: state.id,
      name: state.name_arc(),
      group: state.group_arc(),
      kind: state.kind(),
      runs: state.runs(),
      timestamp_ms: sched_opt.map_or_else(|| cordis_core::now_epoch_ms() as i64, |s| s.clock.now_ms_at(s.now_on_runtime())),
      reason,
    });
  }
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
    f.debug_struct("JobContext")
      .field("job_id", &self.inner.job_id)
      .field("name", &self.name())
      .field("run_number", &self.inner.run_number)
      .field("scheduled_fire_time_ms", &self.inner.scheduled_fire_time_ms)
      .field("fire_time_ms", &self.inner.fire_time_ms)
      .field("is_manual_trigger", &self.inner.is_manual_trigger)
      .field("deadline", &self.inner.deadline)
      .field("cancelled", &self.is_cancelled())
      .finish()
  }
}
impl JobContext {
  #[inline]
  fn new(state: &JobState, run_number: u64, scheduled_fire_time_ms: i64, fire_time_ms: i64, is_manual_trigger: bool, deadline: Option<Instant>) -> Self {
    Self {
      inner: Arc::new(JobContextInner {
        job_id: state.id,
        name: state.extra.as_deref().and_then(|e| e.name.clone()),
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
  #[inline]
  fn cancel(&self) {
    if !self.inner.cancelled.swap(true, Ordering::AcqRel) {
      self.inner.notify.notify_waiters();
    }
  }
  /// Returns the unique timer job ID.
  #[inline]
  pub fn job_id(&self) -> u64 {
    self.inner.job_id
  }

  /// Returns the optional name assigned to this timer job.
  #[inline]
  pub fn name(&self) -> Option<&str> {
    self.inner.name.as_deref()
  }

  /// Returns the 1-based execution number for this run.
  #[inline]
  pub fn run_number(&self) -> u64 {
    self.inner.run_number
  }

  /// Returns the scheduled wall-clock fire timestamp in Unix milliseconds.
  #[inline]
  pub fn scheduled_fire_time_ms(&self) -> i64 {
    self.inner.scheduled_fire_time_ms
  }

  /// Returns the actual wall-clock fire timestamp in Unix milliseconds.
  #[inline]
  pub fn fire_time_ms(&self) -> i64 {
    self.inner.fire_time_ms
  }

  /// Returns `true` when this run was initiated by [`TimerHandle::trigger`].
  #[inline]
  pub fn is_manual_trigger(&self) -> bool {
    self.inner.is_manual_trigger
  }

  /// Returns the monotonic timeout deadline for this run, if `run_timeout` is configured.
  #[inline]
  pub fn deadline(&self) -> Option<Instant> {
    self.inner.deadline
  }

  /// Returns `true` once cooperative cancellation has been requested for this run.
  #[inline]
  pub fn is_cancelled(&self) -> bool {
    self.inner.cancelled.load(Ordering::Acquire)
  }

  /// Resolves immediately once this run has been cooperatively cancelled by cancel, timeout, preemption, disposal, or drain.
  pub async fn cancelled(&self) {
    if self.is_cancelled() {
      return;
    }
    loop {
      let mut notified = pin!(self.inner.notify.notified());
      notified.as_mut().enable();
      if self.is_cancelled() {
        return;
      }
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
  #[inline]
  fn encode_instant(&self, deadline: Option<Instant>) -> u64 {
    deadline.and_then(|d| u64::try_from(d.saturating_duration_since(self.tokio_start).as_nanos()).ok()).filter(|&v| v != NONE_DEADLINE_NS).unwrap_or(NONE_DEADLINE_NS)
  }
  #[inline]
  fn decode_instant(&self, encoded: u64) -> Option<Instant> {
    (encoded != NONE_DEADLINE_NS).then(|| self.tokio_start.checked_add(Duration::from_nanos(encoded))).flatten()
  }
  #[inline]
  fn tokio_elapsed_ms(&self, now: Instant) -> u64 {
    let d = now.saturating_duration_since(self.tokio_start);
    d.as_secs().saturating_mul(1_000).saturating_add(u64::from(d.subsec_nanos().div_ceil(1_000_000)))
  }
  #[inline]
  fn refresh_drift_ms(&self) -> i64 {
    let sys_ms = (cordis_core::now_epoch_ms() as i64).saturating_add(self.test_wall_offset_ms.load(Ordering::Acquire));
    let measured = sys_ms.saturating_sub(self.epoch_start_ms).saturating_sub(i64::try_from(self.std_start.elapsed().as_millis()).unwrap_or(i64::MAX));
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
    self.epoch_start_ms.saturating_add(i64::try_from(tokio_ms).unwrap_or(i64::MAX)).saturating_add(self.drift_ms.load(Ordering::Acquire))
  }
  #[inline]
  fn resync_now_ms_at(&self, now: Instant) -> (i64, i64) {
    let tokio_ms = self.tokio_elapsed_ms(now);
    self.last_sync_tokio_ms.store(tokio_ms, Ordering::Relaxed);
    let drift = self.refresh_drift_ms();
    (self.epoch_start_ms.saturating_add(i64::try_from(tokio_ms).unwrap_or(i64::MAX)).saturating_add(drift), drift)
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
    (opts != JobOptions::default()).then(|| {
      let name = opts.name.take().map(Arc::from);
      let group = opts.group.take().map(Arc::from);
      Box::new(Self { name, group, opts })
    })
  }
}

struct RepeatControl {
  notify: Notify,
  epoch: AtomicU64,
  deadline_ns: AtomicU64,
  in_flight: AtomicUsize,
}
impl RepeatControl {
  #[inline]
  fn new() -> Self {
    Self { notify: Notify::new(), epoch: AtomicU64::new(0), deadline_ns: AtomicU64::new(NONE_DEADLINE_NS), in_flight: AtomicUsize::new(0) }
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
  #[inline]
  fn name(&self) -> Option<&str> {
    self.extra.as_deref().and_then(|e| e.name.as_deref())
  }
  #[inline]
  fn group(&self) -> Option<&str> {
    self.extra.as_deref().and_then(|e| e.group.as_deref())
  }
  #[inline]
  fn name_arc(&self) -> Option<Arc<str>> {
    self.extra.as_deref().and_then(|e| e.name.clone())
  }
  #[inline]
  fn group_arc(&self) -> Option<Arc<str>> {
    self.extra.as_deref().and_then(|e| e.group.clone())
  }
  #[inline]
  fn set_removal_reason(&self, reason: TimerRemovalReason) {
    let _ = self.removal_reason.compare_exchange(0, reason as u8, Ordering::AcqRel, Ordering::Acquire);
  }
  #[inline]
  fn suppress_removal_event(&self) {
    self.flags.fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel);
  }
  #[inline]
  fn try_claim_removal_reason(&self) -> Option<TimerRemovalReason> {
    if self.flags.fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel) & FLAG_REMOVAL_EMITTED != 0 {
      return None;
    }
    Some(TimerRemovalReason::from_u8(self.removal_reason.load(Ordering::Acquire)).unwrap_or_else(|| {
      if self.signal.is_aborted() {
        TimerRemovalReason::FiberDisposed
      } else if self.has_flag(FLAG_CANCELLED) {
        TimerRemovalReason::Cancelled
      } else if self.has_reached_max_runs() {
        TimerRemovalReason::MaxRuns
      } else {
        TimerRemovalReason::Completed
      }
    }))
  }
  #[inline]
  fn opts(&self) -> Option<&JobOptions> {
    self.extra.as_deref().map(|e| &e.opts)
  }
  #[inline]
  fn overlap_policy(&self) -> OverlapPolicy {
    self.opts().and_then(|o| o.overlap).unwrap_or_default()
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
  fn has_flag(&self, mask: u8) -> bool {
    self.flags.load(Ordering::Acquire) & mask != 0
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
  fn runs(&self) -> u64 {
    self.runs.load(Ordering::Acquire)
  }
  #[inline]
  fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  #[inline]
  fn next_run_ms(&self) -> Option<i64> {
    (self.is_active() && !self.is_paused() && !self.has_flag(FLAG_STOPPED) && !self.has_reached_max_runs())
      .then(|| self.next_run_ms.load(Ordering::Acquire))
      .filter(|&ts| ts != NONE_TS && self.is_within_end_at(ts))
  }
  #[inline]
  fn record_run(&self, ts_ms: i64) -> u64 {
    self.previous_run_ms.store(ts_ms, Ordering::Release);
    let next = self.runs.load(Ordering::Relaxed).wrapping_add(1);
    self.runs.store(next, Ordering::Release);
    next
  }
  #[inline]
  fn record_success(&self, duration: Duration) {
    if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
      self.consecutive_failures.store(0, Ordering::Release);
    }
    store_duration_ms(&self.last_run_duration_ms, duration);
  }
  #[inline]
  fn cancel_grace_period(&self) -> Option<Duration> {
    self.opts().and_then(|o| o.cancel_grace_period)
  }
  #[inline]
  fn defers_schedule_while_running(&self, flags: u8) -> bool {
    flags & FLAG_RUNNING != 0 && self.overlap_policy() != OverlapPolicy::AllowAll
  }
  #[inline]
  fn wake_cancel_waiters(&self, prev: u8) {
    if prev & FLAG_RUNNING != 0 {
      fence(Ordering::SeqCst);
      if let Some(n) = self.notify.get() {
        n.notify_waiters();
      }
    }
  }
  #[inline]
  fn mark_evicted_and_uncount(&self, shard: &Shard) {
    if self.flags.load(Ordering::Acquire) & FLAG_COUNTED == 0 {
      self.flags.fetch_or(FLAG_EVICTED, Ordering::AcqRel);
    } else if self.transition_flags(FLAG_EVICTED, FLAG_COUNTED) & FLAG_COUNTED != 0 {
      shard.active_count.fetch_sub(1, Ordering::AcqRel);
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
  fn record_failure(&self, err_ts_ms: i64, duration: Duration) -> u64 {
    self.error_count.fetch_add(1, Ordering::AcqRel);
    let streak = self.consecutive_failures.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    self.last_error_at_ms.store(err_ts_ms, Ordering::Release);
    store_duration_ms(&self.last_run_duration_ms, duration);
    streak
  }
  #[inline]
  fn transition_flags(&self, set_mask: u8, clear_mask: u8) -> u8 {
    let mut cur = self.flags.load(Ordering::Acquire);
    loop {
      let next = (cur | set_mask) & !clear_mask;
      ret_if!(next == cur, cur);
      match self.flags.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => return cur,
        Err(actual) => cur = actual,
      }
    }
  }
  #[inline]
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
  #[inline]
  fn mark_terminal(&self, set_mask: u8, shard: Option<&Shard>) -> (bool, bool) {
    let prev = self.transition_flags(set_mask, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, shard);
    let newly_cancelled = set_mask & FLAG_CANCELLED != 0 && prev & FLAG_CANCELLED == 0;
    if newly_cancelled {
      self.wake_cancel_waiters(prev);
    }
    (newly_cancelled, prev & FLAG_EVICTED != 0)
  }
  #[inline]
  fn mark_cancelled_and_finished_batch(&self) -> usize {
    let prev = self.transition_flags(FLAG_CANCELLED | FLAG_FINISHED | FLAG_EVICTED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    if prev & FLAG_CANCELLED == 0 {
      self.wake_cancel_waiters(prev);
    }
    usize::from(prev & FLAG_COUNTED != 0)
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
  fn with_sched(&self, f: impl FnOnce(&Arc<Scheduler>, &Arc<Shard>, u64) -> bool) -> bool {
    self.state().is_some_and(|s| s.shard.upgrade().is_some_and(|sh| sh.sched().is_some_and(|sched| f(&sched, &sh, s.id))))
  }
  pub fn id(&self) -> u64 {
    self.state().map_or(0, |s| s.id)
  }
  pub fn name(&self) -> Option<&str> {
    self.state().and_then(JobState::name)
  }
  pub fn group(&self) -> Option<&str> {
    self.state().and_then(JobState::group)
  }
  pub fn max_runs(&self) -> Option<u64> {
    self.opts().and_then(|o| o.max_runs)
  }
  pub fn start_at(&self) -> Option<i64> {
    self.opts().and_then(|o| o.start_at_ms)
  }
  pub fn end_at(&self) -> Option<i64> {
    self.opts().and_then(|o| o.end_at_ms)
  }
  pub fn misfire(&self) -> Option<MisfirePolicy> {
    self.opts().and_then(|o| o.misfire)
  }
  pub fn run_timeout(&self) -> Option<Duration> {
    self.opts().and_then(|o| o.run_timeout)
  }
  pub fn jitter(&self) -> Option<Duration> {
    self.opts().and_then(|o| o.jitter)
  }
  #[cfg(feature = "cron-tz")]
  pub fn timezone(&self) -> Option<CronTimeZone> {
    self.opts().and_then(|o| o.timezone)
  }
  #[cfg(feature = "cron-tz")]
  pub fn dst_policy(&self) -> Option<DstPolicy> {
    self.opts().and_then(|o| o.dst_policy)
  }
  pub fn failure_policy(&self) -> Option<FailurePolicy> {
    self.opts().and_then(|o| o.failure_policy)
  }
  pub fn max_consecutive_failures(&self) -> Option<u64> {
    self.opts().and_then(|o| o.max_consecutive_failures)
  }
  pub fn overlap(&self) -> Option<OverlapPolicy> {
    self.opts().and_then(|o| o.overlap)
  }
  pub fn kind(&self) -> Option<TimerKind> {
    self.state().map(JobState::kind)
  }
  pub fn dispose(&self) {
    self.cancel();
  }
  pub fn is_cancelled(&self) -> bool {
    self.state().is_none_or(JobState::is_cancelled)
  }
  pub fn is_active(&self) -> bool {
    self.state().is_some_and(JobState::is_active)
  }
  pub fn pause(&self) -> bool {
    self.with_sched(Scheduler::pause_job)
  }
  pub fn resume(&self) -> bool {
    self.with_sched(Scheduler::resume_job)
  }
  pub fn is_paused(&self) -> bool {
    self.state().is_some_and(JobState::is_paused)
  }
  pub fn is_running(&self) -> bool {
    self.state().is_some_and(|s| s.has_flag(FLAG_RUNNING))
  }
  pub fn trigger(&self) -> bool {
    self.with_sched(Scheduler::trigger_job)
  }
  pub fn next_run(&self) -> Option<i64> {
    self.state().and_then(JobState::next_run_ms)
  }
  pub fn previous_run(&self) -> Option<i64> {
    self.state().and_then(|s| load_ts(&s.previous_run_ms))
  }
  pub fn runs(&self) -> u64 {
    self.state().map_or(0, JobState::runs)
  }
  pub fn error_count(&self) -> u64 {
    self.state().map_or(0, |s| s.error_count.load(Ordering::Acquire))
  }
  pub fn consecutive_failures(&self) -> u64 {
    self.state().map_or(0, |s| s.consecutive_failures.load(Ordering::Acquire))
  }
  pub fn last_error_at(&self) -> Option<i64> {
    self.state().and_then(|s| load_ts(&s.last_error_at_ms))
  }
  pub fn last_run_duration(&self) -> Option<Duration> {
    self.state().and_then(|s| load_ts(&s.last_run_duration_ms)).map(|ms| Duration::from_millis(ms as u64))
  }
  /// Returns the configured cooperative cancellation grace period for this job, if any.
  #[inline]
  pub fn cancel_grace_period(&self) -> Option<Duration> {
    self.opts().and_then(|o| o.cancel_grace_period)
  }
  /// Updates this active timer's schedule in place while preserving its ID, name, and run counter.
  pub fn reschedule(&self, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let s = self.state().ok_or(ScheduleError::UnsupportedReschedule)?;
    let sh = s.shard.upgrade().ok_or(ScheduleError::UnsupportedReschedule)?;
    sh.sched().ok_or(ScheduleError::UnsupportedReschedule)?.reschedule_in_shard(&sh, s.id, schedule, false).map(|_| ())
  }
  /// Cancels the scheduled timer immediately.
  pub fn cancel(&self) {
    let Some(s) = self.state() else { return };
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
    let Some(s) = self.state().filter(|_| count > 0) else { return Vec::new() };
    let limit = match s.opts().and_then(|o| o.max_runs).map(|max| max.saturating_sub(s.runs())) {
      Some(0) => return Vec::new(),
      Some(rem) => usize::try_from(rem).map_or(count, |r| count.min(r)),
      None => count,
    };
    let Some(mut cur) = s.next_run_ms() else { return Vec::new() };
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
        RepeatSpec::Cron(cs) => cs.schedule.next_utc_millis_after(cur),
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
impl TimerHeap {
  #[inline]
  fn peek_deadline(&self) -> Option<Instant> {
    self.deadlines.first().copied()
  }
  #[inline]
  fn peek(&self) -> Option<(Instant, u32)> {
    Some((*self.deadlines.first()?, *self.slots.first()?))
  }
  #[inline]
  fn clear(&mut self) {
    self.deadlines.clear();
    self.slots.clear();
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
  #[inline]
  fn call(&mut self, _make_ctx: impl FnOnce() -> JobContext) -> Fut {
    (self.0)()
  }
}
struct CtxTask<F>(F);
impl<F: FnMut(JobContext) -> Fut + Send + 'static, Fut> RepeatTask<Fut> for CtxTask<F> {
  const NEEDS_CTX: bool = true;
  #[inline]
  fn call(&mut self, make_ctx: impl FnOnce() -> JobContext) -> Fut {
    (self.0)(make_ctx())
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
    self.map_or_else(|e| RunOutcome::Failed(e.into()), |()| RunOutcome::Completed)
  }
}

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
  fn kind(&self) -> TimerKind {
    match self {
      Self::Every { .. } => TimerKind::Every,
      Self::Cron(_) => TimerKind::Cron,
    }
  }
  #[inline]
  fn label(&self) -> &'static str {
    match self {
      Self::Every { .. } => "timer every",
      Self::Cron(_) => "timer cron",
    }
  }
  #[inline]
  fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    matches!(self, Self::Cron(_)) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some())
  }
  #[inline]
  fn plan(&mut self, state: &JobState, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    match next {
      NextSchedule::Delay { delay, logical } => compute_delay_plan(state, now, now_ms, delay, logical),
      NextSchedule::Cron(cursor) => match self {
        Self::Cron(cs) => compute_cron_plan(state, cs, now, now_ms, cursor),
        Self::Every { .. } => None,
      },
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
  #[inline]
  fn bump_schedule_epoch(&mut self) {
    self.schedule_epoch = self.schedule_epoch.wrapping_add(1);
  }
  #[inline]
  fn clear_deadline_and_signal(&mut self, clock: &VirtualClock) {
    self.repeat_deadline = None;
    self.backoff_override = None;
    self.bump_schedule_epoch();
    self.ctrl.set_deadline(clock, None);
    self.ctrl.signal_change();
  }
}
enum JobBody {
  After(Option<AfterTask>),
  Repeat(Box<RepeatBody>),
}
impl JobBody {
  #[inline]
  fn kind(&self) -> TimerKind {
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
fn list_link_head(slots: &mut [Slot], head: &mut u32, slot: u32, list: usize) -> u32 {
  let old = std::mem::replace(head, slot);
  if old != NONE_SLOT
    && let Some(Slot::Occupied(h)) = slots.get_mut(old as usize)
  {
    h.links[list].0 = slot;
  }
  old
}
#[inline]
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
  #[inline]
  fn apply_repeat_plan(&mut self, plan: &RepeatPlan, clock: &VirtualClock, signal_ctrl: bool) {
    self.remaining = plan.extra_remaining;
    self.has_paused_rem = false;
    self.state.set_next_run_ms(plan.target_ms);
    if let JobBody::Repeat(rb) = &mut self.body {
      rb.repeat_deadline = plan.chunk_deadline;
      rb.logical_deadline = plan.logical_deadline;
      rb.backoff_override = None;
      rb.ctrl.set_deadline(clock, plan.chunk_deadline);
      if signal_ctrl {
        rb.bump_schedule_epoch();
        rb.ctrl.signal_change();
      }
    }
  }
}

enum Slot {
  Occupied(JobRecord),
  Vacant { next_free: u32 },
}
impl Slot {
  #[inline]
  fn take_occupied(&mut self, next_free: u32) -> Option<JobRecord> {
    matches!(self, Self::Occupied(_)).then(|| match std::mem::replace(self, Self::Vacant { next_free }) {
      Self::Occupied(rec) => Some(rec),
      Self::Vacant { .. } => None,
    })?
  }
}
struct FiberEntry {
  head: u32,
  len: usize,
  meta: Arc<FiberMeta>,
}
struct GroupEntry {
  head: u32,
  len: usize,
}
#[derive(Default)]
struct ShardInner {
  slots: Vec<Slot>,
  free_head: u32,
  active_head: u32,
  active_len: usize,
  seq_next: u64,
  seq_end: u64,
  wall_clock_after_jobs: usize,
  wall_clock_repeat_jobs: usize,
  applied_drift_ms: i64,
  overflow_slots: FastMap<u64, usize>,
  fibers: FastMap<FiberKey, FiberEntry>,
  cached_fiber: Option<(FiberKey, Arc<FiberMeta>)>,
  groups: FastMap<Arc<str>, GroupEntry>,
  heap: TimerHeap,
  immediate_triggers: VecDeque<u64>,
  active_driver: Option<u64>,
  next_driver_gen: u64,
  driver_notified: bool,
  used_bit_set: bool,
  removed: bool,
}
impl ShardInner {
  fn new() -> Self {
    Self { free_head: NONE_SLOT, active_head: NONE_SLOT, ..Self::default() }
  }
  #[inline]
  fn next_seq(&mut self) -> u64 {
    if self.seq_next == self.seq_end {
      let base = NEXT_JOB_SEQ.0.fetch_add(SEQ_BATCH_SIZE, Ordering::Relaxed);
      self.seq_next = base;
      self.seq_end = base.wrapping_add(SEQ_BATCH_SIZE);
    }
    let s = self.seq_next;
    self.seq_next = s.wrapping_add(1);
    s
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
  has_driver: AtomicBool,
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
      has_driver: AtomicBool::new(false),
      has_pending_evictions: AtomicBool::new(false),
      pending_evictions: Mutex::new(Vec::new()),
      inner: Mutex::new(ShardInner::new()),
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
  fn enqueue_completed_oneshot(self: &Arc<Self>, job_id: u64) {
    let hit_threshold = {
      let mut pending = lock(&self.pending_evictions);
      pending.push(job_id);
      self.has_pending_evictions.store(true, Ordering::SeqCst);
      pending.len() >= PENDING_EVICT_WAKE_THRESHOLD
    };
    if !self.has_driver.load(Ordering::SeqCst) {
      self.remove_job_fast(job_id, false);
    } else if hit_threshold || self.active_count.load(Ordering::Acquire) == 0 {
      self.notify.notify_one();
    }
  }
  fn remove_job_fast(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let has_pending = self.has_pending_evictions();
    let mut pending_ids = Vec::new();
    if has_pending {
      self.take_pending_evictions(&mut pending_ids);
    }
    let (evicted, pending_evicted, should_notify, became_empty) = {
      let mut inner = lock(&self.inner);
      let mut pending_evicted = Vec::new();
      if !pending_ids.is_empty() {
        inner.evict_ids(&pending_ids, self, &mut pending_evicted);
      }
      let drained_empty = !pending_evicted.is_empty() && !inner.needs_driver();
      let slot = inner.get_by_id(job_id).map(|(s, _)| s);
      let (ev, was_top) = slot.and_then(|s| inner.evict_slot(s, self, true)).map_or((None, false), |(ev, top)| (Some(ev), top));
      let should_notify = ((notify_driver && (was_top || !inner.needs_driver())) || drained_empty) && inner.take_notify_token();
      (ev, pending_evicted, should_notify, inner.is_empty() && inner.active_driver.is_none())
    };
    drop_evicted_batch(None, self, pending_evicted, evicted, None);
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
  fn is_empty(&self) -> bool {
    self.active_len == 0
  }
  #[inline]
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
    match self.slots.get(slot)? {
      Slot::Occupied(rec) if rec.state.id == id => Some((slot, rec)),
      _ => None,
    }
  }
  #[inline]
  fn take_notify_token(&mut self) -> bool {
    !std::mem::replace(&mut self.driver_notified, true)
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
  fn heap_remove_slot(&mut self, slot: usize) -> bool {
    let Some(Slot::Occupied(rec)) = self.slots.get_mut(slot) else { return false };
    let idx = std::mem::replace(&mut rec.heap_idx, NONE_SLOT);
    idx != NONE_SLOT && self.heap_remove_at(idx as usize)
  }
  #[inline]
  fn heap_pop(&mut self) -> Option<(Instant, u32)> {
    let (top_d, top_s) = self.heap.peek()?;
    Self::set_slot_heap_idx(&mut self.slots, top_s, NONE_SLOT);
    let _ = self.heap_remove_at(0);
    Some((top_d, top_s))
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
      let mut min_i = first;
      let mut min_d = self.heap.deadlines[first];
      for (off, &d) in self.heap.deadlines[(first + 1)..(first + 4).min(len)].iter().enumerate() {
        if d < min_d {
          min_i = first + 1 + off;
          min_d = d;
        }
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
    if existing_idx != NONE_SLOT && (existing_idx as usize) < self.heap.deadlines.len() {
      let idx = existing_idx as usize;
      let old = self.heap.deadlines[idx];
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
      for i in (0..=((write - 2) >> 2)).rev() {
        let d = self.heap.deadlines[i];
        let s = self.heap.slots[i];
        self.heap_sift_down(i, d, s);
      }
    }
  }
  #[inline]
  fn alloc_slot(&mut self) -> usize {
    if self.free_head != NONE_SLOT
      && let Some(&Slot::Vacant { next_free }) = self.slots.get(self.free_head as usize)
    {
      return std::mem::replace(&mut self.free_head, next_free) as usize;
    }
    self.slots.push(Slot::Vacant { next_free: NONE_SLOT });
    self.slots.len() - 1
  }
  fn evict_ids(&mut self, ids: &[u64], shard: &Shard, out: &mut Vec<EvictedJob>) {
    ret_if!(ids.is_empty());
    let before = self.active_len;
    for &job_id in ids {
      if let Some((slot, _)) = self.get_by_id(job_id)
        && let Some((ev, _)) = self.evict_slot(slot, shard, false)
      {
        out.push(ev);
      }
    }
    if self.active_len != before {
      shard.live_slots.store(self.active_len, Ordering::Release);
    }
  }
  fn insert_job(&mut self, shard: &Arc<Shard>, ctx: Context, fiber: (FiberKey, Option<Arc<FiberMeta>>), body: JobBody, extra: Option<Box<JobExtra>>, signal: AbortSignal) -> (usize, Arc<JobState>) {
    let (fiber_key, meta_opt) = fiber;
    let slot = self.alloc_slot();
    let seq = self.next_seq();
    let id = if slot < SLOT_MASK as usize {
      encode_job_id(seq, shard.index, slot as u64)
    } else {
      let overflow_id = encode_job_id(seq, shard.index, SLOT_MASK);
      self.overflow_slots.insert(overflow_id, slot);
      overflow_id
    };
    let state = Arc::new(JobState::new(id, fiber_key, body.kind(), extra, signal, shard));
    shard.active_count.fetch_add(1, Ordering::AcqRel);
    let bit = 1u32 << shard.index;
    if !std::mem::replace(&mut self.used_bit_set, true) {
      shard.used_shards.fetch_or(bit, Ordering::Release);
    }
    let old_fiber = match self.fibers.entry(fiber_key) {
      Entry::Occupied(mut e) => {
        e.get_mut().len += 1;
        list_link_head(&mut self.slots, &mut e.get_mut().head, slot as u32, LIST_FIBER)
      }
      Entry::Vacant(e) => {
        let meta = if let Some((_, m)) = self.cached_fiber.take_if(|(k, _)| *k == fiber_key) {
          m
        } else if let Some(m) = meta_opt {
          m
        } else {
          Arc::new(FiberMeta { shard_mask: AtomicU32::new(0), sub: Arc::new(OnceLock::new()) })
        };
        if meta.shard_mask.load(Ordering::Relaxed) & bit == 0 {
          meta.shard_mask.fetch_or(bit, Ordering::SeqCst);
        }
        e.insert(FiberEntry { head: slot as u32, len: 1, meta });
        NONE_SLOT
      }
    };
    let old_group = state.extra.as_deref().and_then(|ex| ex.group.as_ref()).map_or(NONE_SLOT, |g| match self.groups.entry(Arc::clone(g)) {
      Entry::Occupied(mut e) => {
        e.get_mut().len += 1;
        list_link_head(&mut self.slots, &mut e.get_mut().head, slot as u32, LIST_GROUP)
      }
      Entry::Vacant(e) => {
        e.insert(GroupEntry { head: slot as u32, len: 1 });
        shard.group_count.fetch_add(1, Ordering::AcqRel);
        NONE_SLOT
      }
    });
    let old_active = list_link_head(&mut self.slots, &mut self.active_head, slot as u32, LIST_ACTIVE);
    if is_wall_clock_after(&body, state.opts()) {
      self.wall_clock_after_jobs += 1;
    } else if is_wall_clock_repeat(&body, state.opts()) {
      self.wall_clock_repeat_jobs += 1;
    }
    self.slots[slot] = Slot::Occupied(JobRecord {
      state: Arc::clone(&state),
      ctx,
      body,
      heap_idx: NONE_SLOT,
      links: [(NONE_SLOT, old_active), (NONE_SLOT, old_fiber), (NONE_SLOT, old_group)],
      remaining: Duration::ZERO,
      has_paused_rem: false,
      trigger_pending: 0,
    });
    self.active_len += 1;
    shard.live_slots.store(self.active_len, Ordering::Release);
    (slot, state)
  }
  #[inline]
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord, shard: &Shard) -> Option<Arc<FiberMeta>> {
    let fk = record.state.fiber_key;
    let empty = self.fibers.get_mut(&fk).is_some_and(|e| {
      e.len = e.len.saturating_sub(1);
      list_unlink(&mut self.slots, slot as u32, record.links[LIST_FIBER], &mut e.head, LIST_FIBER)
    });
    if empty {
      self.fibers.remove(&fk).and_then(|f| {
        self.cached_fiber.replace((fk, f.meta)).map(|(_, old_meta)| {
          old_meta.shard_mask.fetch_and(!(1u32 << shard.index), Ordering::AcqRel);
          old_meta
        })
      })
    } else {
      None
    }
  }
  #[inline]
  fn cleanup_evicted_maps(&mut self, slot: usize, record: &JobRecord, shard: &Shard, unlink_group: bool, store_live: bool) {
    if slot < NONE_SLOT as usize {
      self.free_head = slot as u32;
    }
    let _ = list_unlink(&mut self.slots, slot as u32, record.links[LIST_ACTIVE], &mut self.active_head, LIST_ACTIVE);
    self.active_len -= 1;
    if store_live {
      shard.live_slots.store(self.active_len, Ordering::Release);
    }
    if is_wall_clock_after(&record.body, record.state.opts()) {
      self.wall_clock_after_jobs -= 1;
    } else if is_wall_clock_repeat(&record.body, record.state.opts()) {
      self.wall_clock_repeat_jobs -= 1;
    }
    if slot >= SLOT_MASK as usize {
      self.overflow_slots.remove(&record.state.id);
    }
    if unlink_group && let Some(group) = record.state.group() {
      let empty = self.groups.get_mut(group).is_some_and(|e| {
        e.len = e.len.saturating_sub(1);
        list_unlink(&mut self.slots, slot as u32, record.links[LIST_GROUP], &mut e.head, LIST_GROUP)
      });
      if empty {
        self.groups.remove(group);
        shard.group_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
  }
  fn evict_slot(&mut self, slot: usize, shard: &Shard, store_live: bool) -> Option<(EvictedJob, bool)> {
    let prev_free = self.free_head;
    let record = self.slots.get_mut(slot)?.take_occupied(prev_free)?;
    let was_top = record.heap_idx != NONE_SLOT && self.heap_remove_at(record.heap_idx as usize);
    self.cleanup_evicted_maps(slot, &record, shard, true, store_live);
    record.state.mark_evicted_and_uncount(shard);
    if let Some(ctrl) = record.body.repeat_ctrl() {
      ctrl.signal_change();
    }
    let sub = self.unlink_fiber_slot(slot, &record, shard);
    Some(((record, sub), was_top))
  }
  fn realign_wall_clock_jobs(&mut self, clock: &VirtualClock, now: Instant, now_ms: i64) {
    ret_if!(self.wall_clock_after_jobs == 0 && self.wall_clock_repeat_jobs == 0);
    let mut cur = self.active_head;
    while cur != NONE_SLOT {
      let slot = cur as usize;
      let Some(Slot::Occupied(j)) = self.slots.get_mut(slot) else { break };
      cur = j.links[LIST_ACTIVE].1;
      if !j.state.is_active() || j.state.is_paused() || j.state.has_flag(FLAG_RUNNING) {
        continue;
      }
      match &j.body {
        JobBody::After(_) => {
          let heap_rem = if j.heap_idx != NONE_SLOT { self.heap.deadlines[j.heap_idx as usize].saturating_duration_since(now) } else { Duration::ZERO };
          let rem = j.remaining;
          if let Some(delay) = realign_window(&j.state, now_ms, || heap_rem.saturating_add(rem)) {
            let (h_idx, dl) = set_job_chunk(j, now, delay);
            let _ = self.apply_chunk_to_heap(slot, h_idx, dl);
          }
        }
        JobBody::Repeat(rb) if rb.spec.is_wall_clock(j.state.opts()) => {
          if matches!(rb.spec, RepeatSpec::Every { .. }) {
            let chunk_rem = rb.ctrl.load_deadline(clock).map_or(Duration::ZERO, |dl| dl.saturating_duration_since(now));
            let _ = realign_window(&j.state, now_ms, || chunk_rem.saturating_add(j.remaining));
          }
          rb.ctrl.notify.notify_one();
        }
        _ => {}
      }
    }
  }
  #[inline]
  fn terminal_evict_slot(&mut self, slot: usize, shard: &Shard, mask: u8) -> Option<(EvictedJob, bool)> {
    if let Some(Slot::Occupied(job)) = self.slots.get(slot) {
      let _ = job.state.mark_terminal(mask, Some(shard));
    }
    self.evict_slot(slot, shard, true)
  }
  fn evict_list_batch(&mut self, shard: &Shard, mut cur: u32, list: usize, unlink_group: bool, mut on_record: impl FnMut(&mut Self, usize, &JobRecord), out: &mut Vec<JobRecord>) -> usize {
    let mut uncount_total = 0usize;
    let mut marked = 0usize;
    let mut first_heap = NONE_SLOT;
    while cur != NONE_SLOT {
      let idx = cur as usize;
      let prev_free = self.free_head;
      let Some(record) = self.slots.get_mut(idx).and_then(|s| s.take_occupied(prev_free)) else { break };
      cur = record.links[list].1;
      if record.heap_idx != NONE_SLOT {
        if marked == 0 {
          first_heap = record.heap_idx;
        } else {
          if marked == 1 {
            self.heap.slots[first_heap as usize] = NONE_SLOT;
          }
          self.heap.slots[record.heap_idx as usize] = NONE_SLOT;
        }
        marked += 1;
      }
      self.cleanup_evicted_maps(idx, &record, shard, unlink_group, false);
      on_record(self, idx, &record);
      uncount_total += record.state.mark_cancelled_and_finished_batch();
      if let Some(ctrl) = record.body.repeat_ctrl() {
        ctrl.signal_change();
      }
      out.push(record);
    }
    shard.live_slots.store(self.active_len, Ordering::Release);
    if self.is_empty() {
      self.heap.clear();
    } else if marked == 1 {
      let _ = self.heap_remove_at(first_heap as usize);
    } else if marked > 1 {
      self.heap_compact_marked();
    }
    if uncount_total > 0 {
      shard.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
    }
    uncount_total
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
    let (h_idx, dl) = set_job_chunk(self.get_slot_mut(slot)?, now, delay);
    self.apply_chunk_to_heap(slot, h_idx, dl)
  }
  #[inline]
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
    let prev_top = self.heap.peek_deadline();
    let step = self.get_slot_mut(slot).and_then(|j| {
      let plan = compute_delay_plan(&j.state, now, now_ms, delay, None)?;
      j.remaining = plan.extra_remaining;
      j.has_paused_rem = false;
      j.state.set_next_run_ms(plan.target_ms);
      Some((j.heap_idx, plan.chunk_deadline))
    });
    if let Some((h_idx, dl)) = step {
      let maybe_deadline = self.apply_chunk_to_heap(slot, h_idx, dl);
      let driver_gen = self.ensure_driver_gen(shard);
      let needs_wake = driver_gen.is_none() && (prev_top.is_none() || maybe_deadline.is_some_and(|d| prev_top.is_some_and(|top| d < top)));
      (driver_gen, needs_wake && self.take_notify_token(), None)
    } else {
      let evicted = self.terminal_evict_slot(slot, shard, FLAG_FINISHED).map(|(ev, _)| ev);
      (None, self.active_driver.is_some() && !self.needs_driver() && self.take_notify_token(), evicted)
    }
  }
  #[inline]
  fn schedule_repeat_slot(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, next: NextSchedule) -> Option<EvictedJob> {
    let ok = self.get_slot_mut(slot).is_some_and(|job| {
      let JobBody::Repeat(rb) = &mut job.body else { return false };
      let Some(plan) = rb.spec.plan(&job.state, now, now_ms, next) else { return false };
      job.apply_repeat_plan(&plan, &shard.clock, true);
      true
    });
    (!ok).then(|| self.terminal_evict_slot(slot, shard, FLAG_FINISHED).map(|(ev, _)| ev)).flatten()
  }
}

#[inline]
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
      state.set_removal_reason(TimerRemovalReason::MaxRuns);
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
    let (dl, rem) = split_sleep_chunk(now, eff.saturating_add(compute_bounded_jitter(state, now_ms, target_ms)));
    (dl, rem, logical_dl)
  } else {
    let (dl, rem) = split_sleep_chunk(now, delay);
    (dl, rem, logical.or_else(|| if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) }))
  };
  Some(RepeatPlan { chunk_deadline, extra_remaining, logical_deadline, target_ms })
}
#[inline]
fn compute_cron_plan(state: &JobState, cron_state: &mut CronJobState, now: Instant, now_ms: i64, cursor_ms: i64) -> Option<RepeatPlan> {
  if state.has_reached_max_runs() {
    state.set_removal_reason(TimerRemovalReason::MaxRuns);
    return None;
  }
  let effective_cursor = state.opts().and_then(|o| o.start_at_ms).map_or(cursor_ms, |start| cursor_ms.max(start.saturating_sub(1)));
  let next = cron_state.schedule.next_utc_millis_after(effective_cursor).filter(|&ts| state.is_within_end_at(ts));
  cron_state.next_target_ms = next.unwrap_or(NONE_TS);
  state.set_next_run_ms(next);
  let target_ms = next?;
  let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
  let (chunk_deadline, extra_remaining) = split_sleep_chunk(now, base_delay.saturating_add(compute_bounded_jitter(state, now_ms, Some(target_ms))));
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

#[inline]
fn with_cached_sched<T>(id: RuntimeId, f: impl FnOnce(&Arc<Scheduler>) -> T) -> Option<T> {
  CACHED_SCHED
    .try_with(|cell| {
      let borrow = cell.borrow();
      let (cached_id, sched) = borrow.as_ref()?;
      (*cached_id == id && !sched.removed.load(Ordering::Acquire)).then(|| f(sched))
    })
    .ok()
    .flatten()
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
      let shards = std::array::from_fn(|i| Shard::new(i, Arc::clone(&clock), Arc::clone(&used_shards)));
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
      sched.shards.iter().for_each(|s| {
        let _ = s.sched.set(Arc::downgrade(&sched));
      });
      sched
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
    ret_if!(max_jitter.is_zero(), Duration::ZERO);
  }
  let max_ns = max_jitter.as_nanos();
  let seed = splitmix64(state.id) ^ splitmix64(state.runs().wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (clock_ms as u64));
  let offset_ns = if max_ns <= u128::from(u64::MAX) {
    let span = (max_ns as u64).saturating_add(1);
    u128::from(if span == 0 { seed } else { seed % span })
  } else {
    ((u128::from(splitmix64(seed)) << 64) | u128::from(seed)) % max_ns.saturating_add(1)
  };
  Duration::new((offset_ns / 1_000_000_000) as u64, (offset_ns % 1_000_000_000) as u32)
}
#[inline]
fn set_job_chunk(job: &mut JobRecord, now: Instant, delay: Duration) -> (u32, Option<Instant>) {
  let (deadline_opt, extra_rem) = split_sleep_chunk(now, delay);
  job.remaining = extra_rem;
  job.has_paused_rem = false;
  (job.heap_idx, deadline_opt)
}

enum DispatchedTask {
  ZeroArg(TaskFuture),
  WithContext(Box<dyn FnOnce(JobContext) -> TaskFuture + Send>, JobContext),
}
struct OneshotDispatch {
  state: Arc<JobState>,
  ctx: Context,
  run_number: u64,
  fire_time_ms: i64,
  is_manual_trigger: bool,
  task: DispatchedTask,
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
    if !self.state.finish_oneshot(self.completed_normally, shard, &self.sched) {
      if self.sched.draining.load(Ordering::Acquire) || shard.active_count.load(Ordering::Acquire) == 0 || !shard.has_driver.load(Ordering::Acquire) || self.state.name().is_some() {
        shard.remove_job_fast(self.state.id, false);
      } else {
        shard.enqueue_completed_oneshot(self.state.id);
        emit_removed(Some(&self.sched), &self.ctx, &self.state);
      }
    }
  }
}

#[inline]
fn remove_name_if_matches(by_name: &mut FastMap<Arc<str>, u64>, state: &JobState) {
  if let Some(name) = state.name()
    && by_name.get(name) == Some(&state.id)
  {
    by_name.remove(name);
  }
}
trait EvictedItem {
  fn state(&self) -> &JobState;
  fn into_record(self) -> JobRecord;
}
impl EvictedItem for JobRecord {
  #[inline]
  fn state(&self) -> &JobState {
    &self.state
  }
  #[inline]
  fn into_record(self) -> JobRecord {
    self
  }
}
impl EvictedItem for EvictedJob {
  #[inline]
  fn state(&self) -> &JobState {
    &self.0.state
  }
  #[inline]
  fn into_record(self) -> JobRecord {
    let (record, sub) = self;
    drop(sub);
    record
  }
}
#[inline]
fn finish_evicted_record(sched_opt: Option<&Scheduler>, record: JobRecord) {
  let JobRecord { state, ctx, body, .. } = record;
  drop(body);
  emit_removed(sched_opt, &ctx, &state);
}
#[inline]
fn drop_evicted<T: EvictedItem, I: AsRef<[T]> + IntoIterator<Item = T>>(sched: Option<&Scheduler>, items: I) {
  if items.as_ref().is_empty() {
    return;
  }
  if let Some(sched) = sched
    && items.as_ref().iter().any(|item| item.state().name().is_some())
  {
    let mut by_name = lock(&sched.by_name);
    for item in items.as_ref() {
      remove_name_if_matches(&mut by_name, item.state());
    }
  }
  for item in items {
    finish_evicted_record(sched, item.into_record());
  }
}
#[inline]
fn drop_evicted_batch(sched_opt: Option<&Arc<Scheduler>>, shard: &Shard, pending: Vec<EvictedJob>, a: Option<EvictedJob>, b: Option<EvictedJob>) {
  let sched = sched_opt.cloned().or_else(|| shard.sched());
  let sched_ref = sched.as_deref();
  drop_evicted(sched_ref, pending);
  if let Some(ev) = a {
    drop_evicted(sched_ref, [ev]);
  }
  if let Some(ev) = b {
    drop_evicted(sched_ref, [ev]);
  }
}
#[inline]
fn note_fiber_disposed(state: &JobState, ctx: &Context) {
  if !is_context_live(ctx) || state.signal.is_aborted() {
    state.set_removal_reason(TimerRemovalReason::FiberDisposed);
  }
}
#[inline]
fn check_cancelled_or_disposed(state: &JobState, ctx: &Context) -> bool {
  if state.is_cancelled() || !is_context_live(ctx) {
    note_fiber_disposed(state, ctx);
    true
  } else {
    false
  }
}
#[inline]
fn should_stop_repeat(state: &JobState, shard: &Shard, now_ms: Option<i64>, check_stopped: bool) -> bool {
  if shard.draining.load(Ordering::Acquire) {
    state.set_removal_reason(TimerRemovalReason::Drained);
    return true;
  }
  if check_stopped && state.has_flag(FLAG_STOPPED) {
    return true;
  }
  if let Some(now_ms) = now_ms {
    if state.has_reached_max_runs() {
      state.set_removal_reason(TimerRemovalReason::MaxRuns);
      return true;
    }
    if !state.is_within_end_at(now_ms) {
      return true;
    }
  }
  false
}
enum StartInvoke<T> {
  Cancelled,
  Panicked(Box<dyn std::any::Any + Send>),
  Ready(T),
}
#[inline]
fn start_and_invoke<T>(ctx: &Context, state: &JobState, run_number: u64, fire_time_ms: i64, is_manual_trigger: bool, invoke: impl FnOnce() -> T) -> StartInvoke<T> {
  if state.is_cancelled() || !is_context_live(ctx) {
    return StartInvoke::Cancelled;
  }
  emit_started(ctx, state, run_number, fire_time_ms, is_manual_trigger);
  if state.is_cancelled() || !is_context_live(ctx) {
    return StartInvoke::Cancelled;
  }
  match std::panic::catch_unwind(AssertUnwindSafe(invoke)) {
    Ok(val) => StartInvoke::Ready(val),
    Err(payload) => StartInvoke::Panicked(payload),
  }
}

enum FiberMetaInit {
  Ready(Arc<FiberMeta>),
  SchedulerRemoved,
  InactiveContext,
}

#[inline]
fn get_or_init_fiber_meta(sched: &Arc<Scheduler>, fk: FiberKey, signal: &AbortSignal, fiber: &cordis_core::Fiber, ctx: &Context) -> FiberMetaInit {
  let (meta, needs_sub) = {
    let mut fiber_meta = lock(&sched.fiber_meta);
    if sched.removed.load(Ordering::Acquire) {
      return FiberMetaInit::SchedulerRemoved;
    }
    match fiber_meta.entry(fk) {
      Entry::Occupied(e) => (Arc::clone(e.get()), false),
      Entry::Vacant(e) => {
        let meta = Arc::new(FiberMeta { shard_mask: AtomicU32::new(0), sub: Arc::new(OnceLock::new()) });
        e.insert(Arc::clone(&meta));
        (meta, true)
      }
    }
  };
  if needs_sub {
    let abort_sched = Arc::downgrade(sched);
    let _ = meta.sub.set(signal.on_abort_scoped(move || {
      if let Some(sched) = abort_sched.upgrade() {
        sched.cancel_fiber(fk);
      }
    }));
    if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
      sched.cancel_fiber(fk);
      return FiberMetaInit::InactiveContext;
    }
  }
  FiberMetaInit::Ready(meta)
}

fn check_and_evict_stale_name(sched: &Scheduler, by_name: &mut FastMap<Arc<str>, u64>, name: &str, pending_evicted: &mut Vec<EvictedJob>) -> Result<Option<EvictedJob>, ScheduleError> {
  let Some(&existing_id) = by_name.get(name) else { return Ok(None) };
  let existing_shard = sched.shard_for_id(existing_id);
  let mut pending_ids = Vec::new();
  existing_shard.take_pending_evictions(&mut pending_ids);
  let mut stale = None;
  let start = pending_evicted.len();
  {
    let mut inner = lock(&existing_shard.inner);
    inner.evict_ids(&pending_ids, existing_shard, pending_evicted);
    if let Some((existing_slot, existing)) = inner.get_by_id(existing_id) {
      if existing.state.is_active() && is_context_live(&existing.ctx) {
        drop(inner);
        for (rec, _) in &pending_evicted[start..] {
          remove_name_if_matches(by_name, &rec.state);
        }
        return Err(ScheduleError::DuplicateName);
      }
      note_fiber_disposed(&existing.state, &existing.ctx);
      stale = inner.terminal_evict_slot(existing_slot, existing_shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev);
    }
  }
  by_name.remove(name);
  for (rec, _) in &pending_evicted[start..] {
    remove_name_if_matches(by_name, &rec.state);
  }
  Ok(stale)
}

enum RegisterKind {
  After(AfterTask, Duration),
  Repeat(RepeatSpec, Arc<RepeatControl>),
}
enum Registered {
  After,
  Repeat(Arc<Scheduler>, Option<(RepeatPlan, RepeatSpec, i64)>),
}
fn register_job(ctx: &Context, kind: RegisterKind, extra: Option<Box<JobExtra>>) -> Result<(Arc<JobState>, Registered), ScheduleError> {
  let fiber = ctx.fiber();
  let signal = ctx.fiber().signal();
  ensure!(!signal.is_aborted() && is_fiber_live(fiber, ctx), ScheduleError::InactiveContext);
  let Ok(handle) = RuntimeHandle::try_current() else { return Err(ScheduleError::RuntimeUnavailable) };
  let fk = fiber_key_of(fiber, ctx);
  let shard_idx = current_shard_idx();
  let is_repeat = matches!(kind, RegisterKind::Repeat(_, _));
  let mut kind_opt = Some(kind);
  let mut extra_opt = extra;
  let mut signal_opt = Some(signal);
  let mut fiber_meta_opt: Option<(Arc<Scheduler>, Arc<FiberMeta>)> = None;
  loop {
    let has_name = extra_opt.as_deref().and_then(|e| e.name.as_ref()).is_some();
    if fiber_meta_opt.as_ref().is_some_and(|(s, _)| s.removed.load(Ordering::Acquire)) {
      fiber_meta_opt = None;
    }
    let (sched_opt, shard) = if let Some((meta_sched, _)) = &fiber_meta_opt {
      let sched = Arc::clone(meta_sched);
      let shard = Arc::clone(&sched.shards[shard_idx]);
      (Some(sched), shard)
    } else if is_repeat || has_name {
      let sched = get_or_create_scheduler_for(&handle);
      let shard = Arc::clone(&sched.shards[shard_idx]);
      (Some(sched), shard)
    } else {
      (None, get_or_create_shard_for(&handle, shard_idx))
    };
    let now = Instant::now();
    let now_ms = shard.clock.now_ms_at(now);
    let mut pending_ids = Vec::new();
    if shard.has_pending_evictions() {
      shard.take_pending_evictions(&mut pending_ids);
    }
    let mut stale_evicted = None;
    let mut evicted = None;
    let mut pending_evicted = Vec::new();
    let mut need_fiber_meta = false;
    let mut shard_removed = false;
    let locked_res = {
      let mut by_name_guard = has_name.then(|| sched_opt.as_ref().map(|s| lock(&s.by_name))).flatten();
      let name_arc = by_name_guard.as_ref().and_then(|_| extra_opt.as_deref().and_then(|e| e.name.clone()));
      let name_check = match (&mut by_name_guard, &sched_opt, name_arc.as_deref()) {
        (Some(bn), Some(sched), Some(k)) if bn.contains_key(k) => check_and_evict_stale_name(sched, bn, k, &mut pending_evicted),
        _ => Ok(None),
      };
      match name_check {
        Err(err) => Some(Err((err, false, false))),
        Ok(stale) => {
          stale_evicted = stale;
          let mut inner = lock(&shard.inner);
          if inner.removed {
            shard_removed = true;
            None
          } else {
            if !pending_ids.is_empty() {
              inner.evict_ids(&pending_ids, &shard, &mut pending_evicted);
            }
            let err = if shard.draining.load(Ordering::Acquire) {
              Some(ScheduleError::Draining)
            } else if signal_opt.as_ref().is_none_or(AbortSignal::is_aborted) || !is_fiber_live(fiber, ctx) {
              Some(ScheduleError::InactiveContext)
            } else {
              None
            };
            if let Some(err) = err {
              Some(Err((err, !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token(), inner.active_driver.is_none() && inner.is_empty())))
            } else if fiber_meta_opt.is_none() && !inner.fibers.contains_key(&fk) && !inner.cached_fiber.as_ref().is_some_and(|(k, _)| *k == fk) {
              need_fiber_meta = true;
              None
            } else {
              let (body, after_delay) = match kind_opt.take() {
                Some(RegisterKind::After(task, delay)) => (JobBody::After(Some(task)), Some(delay)),
                Some(RegisterKind::Repeat(spec, ctrl)) => {
                  (JobBody::Repeat(Box::new(RepeatBody { spec, ctrl, logical_deadline: None, repeat_deadline: None, backoff_override: None, schedule_epoch: 0 })), None)
                }
                None => return Err(ScheduleError::RuntimeUnavailable),
              };
              let sig = signal_opt.take().unwrap_or_else(|| ctx.fiber().signal());
              let (slot, state) = inner.insert_job(&shard, ctx.clone(), (fk, fiber_meta_opt.take().map(|(_, m)| m)), body, extra_opt.take(), sig);
              if state.signal.is_aborted() || !is_fiber_live(fiber, ctx) {
                state.suppress_removal_event();
                evicted = inner.terminal_evict_slot(slot, &shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev);
                Some(Err((ScheduleError::InactiveContext, !inner.needs_driver() && inner.active_driver.is_some() && inner.take_notify_token(), inner.active_driver.is_none() && inner.is_empty())))
              } else {
                let (driver_gen, should_notify, ev, planned) = if let Some(delay) = after_delay {
                  let (dg, notify, ev) = inner.schedule_after_or_evict(&shard, slot, now, now_ms, delay);
                  (dg, notify, ev, None)
                } else {
                  let drift_ms = shard.clock.drift_ms.load(Ordering::Acquire);
                  let planned = inner.get_slot_mut(slot).and_then(|job| {
                    let JobBody::Repeat(rb) = &mut job.body else { return None };
                    let next = match &rb.spec {
                      RepeatSpec::Every { period } => NextSchedule::Delay { delay: *period, logical: None },
                      RepeatSpec::Cron(_) => NextSchedule::Cron(now_ms),
                    };
                    let plan = rb.spec.plan(&job.state, now, now_ms, next)?;
                    let cloned_spec = rb.spec.clone();
                    job.apply_repeat_plan(&plan, &shard.clock, false);
                    Some((plan, cloned_spec, drift_ms))
                  });
                  let ev = planned.is_none().then(|| inner.terminal_evict_slot(slot, &shard, FLAG_FINISHED).map(|(ev, _)| ev)).flatten();
                  (None, false, ev, planned)
                };
                if ev.is_none()
                  && let (Some(bn), Some(key)) = (&mut by_name_guard, name_arc)
                {
                  bn.insert(key, state.id);
                }
                evicted = ev;
                Some(Ok((state, driver_gen, should_notify, driver_gen.is_none() && inner.active_driver.is_none() && inner.is_empty(), planned)))
              }
            }
          }
        }
      }
    };
    if !pending_evicted.is_empty() || stale_evicted.is_some() || evicted.is_some() {
      drop_evicted_batch(sched_opt.as_ref(), &shard, pending_evicted, stale_evicted, evicted);
    }
    if shard_removed {
      fiber_meta_opt = None;
      continue;
    }
    if need_fiber_meta {
      let sched = sched_opt.as_ref().cloned().or_else(|| shard.sched()).unwrap_or_else(|| get_or_create_scheduler_for(&handle));
      let sig = signal_opt.as_ref().ok_or(ScheduleError::InactiveContext)?;
      match get_or_init_fiber_meta(&sched, fk, sig, fiber, ctx) {
        FiberMetaInit::Ready(meta) => fiber_meta_opt = Some((sched, meta)),
        FiberMetaInit::SchedulerRemoved => {}
        FiberMetaInit::InactiveContext => return Err(ScheduleError::InactiveContext),
      }
      continue;
    }
    let Some(res) = locked_res else { continue };
    let finish_sched = |dg: Option<u64>, notify: bool, prune: bool| match (prune, dg, notify) {
      (true, _, _) => {
        if let Some(s) = sched_opt.as_ref().cloned().or_else(|| shard.sched()) {
          s.prune_if_idle();
        }
      }
      (false, Some(dg), _) => {
        if let Some(s) = sched_opt.as_ref().cloned().or_else(|| shard.sched()) {
          s.spawn_driver(shard_idx, dg);
        }
      }
      (false, None, true) => shard.notify.notify_one(),
      _ => {}
    };
    let (state, driver_gen, should_notify, needs_prune, repeat_plan) = match res {
      Ok(ok) => ok,
      Err((err, should_notify, needs_prune)) => {
        finish_sched(None, should_notify, needs_prune);
        return Err(err);
      }
    };
    finish_sched(driver_gen, should_notify, needs_prune);
    return Ok((state, if is_repeat { Registered::Repeat(sched_opt.ok_or(ScheduleError::RuntimeUnavailable)?, repeat_plan) } else { Registered::After }));
  }
}

struct RepeatInit {
  ctrl: Arc<RepeatControl>,
  spec: RepeatSpec,
  plan: RepeatPlan,
  drift_ms: i64,
}
#[inline]
fn schedule_after_job(ctx: &Context, task: AfterTask, delay: Duration, extra: Option<Box<JobExtra>>) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, RegisterKind::After(task, delay), extra).map(|(state, _)| TimerHandle(Some(state)))
}
fn schedule_repeat_job<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  ctx: &Context, spec: RepeatSpec, extra: Option<Box<JobExtra>>, task: T,
) -> Result<TimerHandle, ScheduleError> {
  let ctrl = Arc::new(RepeatControl::new());
  let (state, reg) = register_job(ctx, RegisterKind::Repeat(spec, Arc::clone(&ctrl)), extra)?;
  if let Registered::Repeat(sched, Some((plan, initial_spec, init_drift))) = reg {
    sched.active_tasks.fetch_add(1, Ordering::AcqRel);
    let guard = RepeatLoopGuard { sched: Arc::clone(&sched), state: Arc::clone(&state), running_cleared: true, cancelled: false };
    let init = RepeatInit { ctrl, spec: initial_spec, plan, drift_ms: init_drift };
    match ctx.fiber().task(repeat_loop(guard, ctx.clone(), init, task)) {
      Ok(tracked) => {
        sched.runtime.spawn(tracked);
      }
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
fn validate_options(#[cfg(feature = "cron-tz")] mut options: JobOptions, #[cfg(not(feature = "cron-tz"))] options: JobOptions) -> Result<Option<Box<JobExtra>>, ScheduleError> {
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
  Ok(JobExtra::from_options(options))
}

impl Scheduler {
  #[inline]
  fn shard_for_id(&self, id: u64) -> &Arc<Shard> {
    &self.shards[shard_index_from_id(id)]
  }
  #[inline]
  fn job_by_id(&self, id: u64) -> Option<TimerHandle> {
    lock(&self.shard_for_id(id).inner).get_by_id(id).and_then(|(_, j)| active_handle(j))
  }
  #[inline]
  fn has_active_id(&self, id: u64) -> bool {
    lock(&self.shard_for_id(id).inner).get_by_id(id).is_some_and(|(_, j)| j.state.is_active())
  }
  #[inline]
  fn total_active_count(&self) -> usize {
    self.sum_shards(|s| s.active_count.load(Ordering::Acquire))
  }
  #[inline]
  fn total_live_slots(&self) -> usize {
    self.sum_shards(|s| s.live_slots.load(Ordering::Acquire))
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
  fn now_and_ms_on_runtime(&self) -> (Instant, i64) {
    let now = self.now_on_runtime();
    (now, self.clock.now_ms_at(now))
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
  fn for_each_shard_in_mask(&self, mut mask: u32, mut f: impl FnMut(usize, &Arc<Shard>)) {
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      f(idx, &self.shards[idx]);
    }
  }
  #[inline]
  fn for_each_used_shard(&self, f: impl FnMut(usize, &Arc<Shard>)) {
    self.for_each_shard_in_mask(self.used_shards.load(Ordering::Acquire), f);
  }
  #[inline]
  fn for_each_group_shard(&self, mut f: impl FnMut(usize, &Arc<Shard>)) {
    self.for_each_used_shard(|idx, shard| {
      if shard.group_count.load(Ordering::Acquire) != 0 {
        f(idx, shard);
      }
    });
  }
  #[inline]
  fn sum_shards(&self, f: impl Fn(&Shard) -> usize) -> usize {
    let mut sum = 0usize;
    self.for_each_used_shard(|_, shard| sum += f(shard));
    sum
  }
  fn spawn_driver(self: &Arc<Self>, shard_idx: usize, driver_gen: u64) {
    self.active_tasks.fetch_add(1, Ordering::AcqRel);
    self.runtime.spawn(driver_loop(DriverDropGuard { sched: Arc::clone(self), shard_idx, driver_gen, disarmed: false }));
  }
  #[inline]
  fn wake_or_spawn(self: &Arc<Self>, shard_idx: usize, driver_gen: Option<u64>) {
    if let Some(dg) = driver_gen {
      self.spawn_driver(shard_idx, dg);
    } else {
      self.shards[shard_idx].notify.notify_one();
    }
  }
  #[inline]
  fn run_drained_shard<R, D>(self: &Arc<Self>, shard: &Arc<Shard>, f: impl FnOnce(&Arc<Shard>, &mut ShardInner) -> (R, D, Option<u64>, bool)) -> R {
    let mut pending_ids = Vec::new();
    if shard.has_pending_evictions() {
      shard.take_pending_evictions(&mut pending_ids);
    }
    let (res, to_drop, pending_evicted, spawn_driver, should_notify) = {
      let mut inner = lock(&shard.inner);
      let mut pending_evicted = Vec::new();
      if !pending_ids.is_empty() {
        inner.evict_ids(&pending_ids, shard, &mut pending_evicted);
      }
      let drained_empty = !pending_evicted.is_empty() && !inner.needs_driver();
      let (res, to_drop, spawn_driver, notify) = f(shard, &mut inner);
      (res, to_drop, pending_evicted, spawn_driver, notify || (drained_empty && inner.take_notify_token()))
    };
    if !pending_evicted.is_empty() {
      drop_evicted(Some(self), pending_evicted);
    }
    drop(to_drop);
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(shard.index, spawn_driver);
    }
    res
  }
  /// Strict lock order: `by_name` -> `shard.inner` (single lock acquisition of `by_name`).
  fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let (changed, shard_idx, evicted, pending_evicted, should_notify) = {
      let mut by_name = lock(&self.by_name);
      let Some(&id) = by_name.get(name) else { return false };
      let shard_idx = shard_index_from_id(id);
      let shard = &self.shards[shard_idx];
      let mut pending_ids = Vec::new();
      if shard.has_pending_evictions() {
        shard.take_pending_evictions(&mut pending_ids);
      }
      let mut pending_evicted = Vec::new();
      let (changed, ev, should_notify) = {
        let mut inner = lock(&shard.inner);
        if !pending_ids.is_empty() {
          inner.evict_ids(&pending_ids, shard, &mut pending_evicted);
        }
        let drained_empty = !pending_evicted.is_empty() && !inner.needs_driver();
        let (changed, ev, was_top) = inner
          .get_by_id(id)
          .filter(|(_, j)| j.state.is_active())
          .map(|(s, rec)| {
            rec.state.set_removal_reason(TimerRemovalReason::Cancelled);
            (s, rec.state.mark_terminal(FLAG_CANCELLED, Some(shard)).0)
          })
          .map_or((false, None, false), |(slot, notify)| inner.evict_slot(slot, shard, true).map_or((notify, None, false), |(ev, top)| (notify, Some(ev), top)));
        (changed, ev, ((changed && (was_top || !inner.needs_driver())) || drained_empty) && inner.take_notify_token())
      };
      if ev.is_some() {
        by_name.remove(name);
      }
      for (rec, _) in &pending_evicted {
        remove_name_if_matches(&mut by_name, &rec.state);
      }
      (changed, shard_idx, ev, pending_evicted, should_notify)
    };
    for (record, sub) in pending_evicted.into_iter().chain(evicted) {
      drop(sub);
      finish_evicted_record(Some(self), record);
    }
    if should_notify {
      self.shards[shard_idx].notify.notify_one();
    }
    if self.shards[shard_idx].live_slots.load(Ordering::Acquire) == 0 && self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
    changed
  }
  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let meta = lock(&self.fiber_meta).remove(&fiber_key);
    let mask = meta.as_ref().map_or_else(|| self.used_shards.load(Ordering::Acquire), |m| m.shard_mask.load(Ordering::Acquire));
    self.for_each_shard_in_mask(mask, |shard_idx, _| self.cancel_fiber_in_shard(shard_idx, fiber_key));
    drop(meta);
    if self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
  }
  fn cancel_fiber_in_shard(self: &Arc<Self>, shard_idx: usize, fiber_key: FiberKey) {
    let mut evicted_recs = Vec::new();
    let mut drop_meta = None;
    let mut drop_cached_meta = None;
    let shard = &self.shards[shard_idx];
    self.run_drained_shard(shard, |shard, inner| {
      if inner.cached_fiber.as_ref().is_some_and(|(k, _)| *k == fiber_key) {
        drop_cached_meta = inner.cached_fiber.take().map(|(_, m)| m);
      }
      if let Some(entry) = inner.fibers.remove(&fiber_key) {
        evicted_recs.reserve(entry.len);
        inner.evict_list_batch(shard, entry.head, LIST_FIBER, true, |_, _, _| {}, &mut evicted_recs);
        drop_meta = Some(entry.meta);
      }
      ((), (), None, !evicted_recs.is_empty() && inner.active_driver.is_some() && inner.take_notify_token())
    });
    for rec in &evicted_recs {
      rec.state.set_removal_reason(TimerRemovalReason::FiberDisposed);
    }
    drop_evicted(Some(self), evicted_recs);
    drop((drop_meta, drop_cached_meta));
  }
  fn cancel_group(self: &Arc<Self>, group: &str) -> usize {
    let mut total = 0usize;
    let mut all_evicted = Vec::new();
    let mut all_metas = Vec::new();
    self.for_each_group_shard(|_, shard| {
      total += self.run_drained_shard(shard, |shard, inner| {
        let Some(entry) = inner.groups.remove(group) else { return (0usize, (), None, false) };
        shard.group_count.fetch_sub(1, Ordering::AcqRel);
        let start_len = all_evicted.len();
        let uncount = inner.evict_list_batch(shard, entry.head, LIST_GROUP, false, |i, slot, rec| all_metas.extend(i.unlink_fiber_slot(slot, rec, shard)), &mut all_evicted);
        (uncount, (), None, all_evicted.len() > start_len && inner.active_driver.is_some() && inner.take_notify_token())
      });
    });
    for rec in &all_evicted {
      rec.state.set_removal_reason(TimerRemovalReason::Cancelled);
    }
    drop_evicted(Some(self), all_evicted);
    drop(all_metas);
    if self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
    total
  }
  fn mutate_group(self: &Arc<Self>, group: &str, mut f: impl FnMut(&Shard, &mut ShardInner, usize) -> (bool, Option<u64>, bool, Option<EvictedJob>)) -> usize {
    let mut total = 0usize;
    let mut all_evicted = Vec::new();
    self.for_each_group_shard(|shard_idx, shard| {
      let (count, spawn_driver, should_notify) = {
        let mut inner = lock(&shard.inner);
        let mut count = 0usize;
        let mut spawn_driver = None;
        let mut should_notify = false;
        walk_group_slots(&mut inner, group, |inner, slot| {
          let (changed, dg, notify, ev) = f(shard, inner, slot);
          count += usize::from(changed);
          spawn_driver = spawn_driver.or(dg);
          should_notify |= notify;
          all_evicted.extend(ev);
        });
        (count, spawn_driver, should_notify)
      };
      if spawn_driver.is_some() || should_notify {
        self.wake_or_spawn(shard_idx, spawn_driver);
      }
      total += count;
    });
    drop_evicted(Some(self), all_evicted);
    total
  }
  #[inline]
  fn pause_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
    let Some(Slot::Occupied(job)) = inner.slots.get_mut(slot) else { return (false, false) };
    ret_if!(!job.state.is_active() || job.state.is_paused() || job.state.has_flag(FLAG_STOPPED) || (matches!(job.body, JobBody::After(_)) && job.state.has_flag(FLAG_RUNNING)), (false, false));
    let prev = job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
    let defers = job.state.defers_schedule_while_running(prev);
    job.state.set_next_run_ms(None);
    match &mut job.body {
      JobBody::After(_) => {
        let h_idx = std::mem::replace(&mut job.heap_idx, NONE_SLOT);
        if !defers {
          let dl = (h_idx != NONE_SLOT).then(|| inner.heap.deadlines[h_idx as usize]);
          job.remaining = dl.map_or(Duration::ZERO, |d| d.saturating_duration_since(now)).saturating_add(job.remaining);
          job.has_paused_rem = true;
        } else {
          job.remaining = Duration::ZERO;
          job.has_paused_rem = false;
        }
        (true, h_idx != NONE_SLOT && inner.heap_remove_at(h_idx as usize))
      }
      JobBody::Repeat(rb) => {
        let keep_rem = matches!(&rb.spec, RepeatSpec::Every { .. }) || matches!(&rb.spec, RepeatSpec::Cron(s) if s.next_target_ms == NONE_TS);
        if !defers
          && keep_rem
          && let Some(dl) = rb.ctrl.load_deadline(&self.clock).or(rb.repeat_deadline)
        {
          job.remaining = dl.saturating_duration_since(now).saturating_add(job.remaining);
          job.has_paused_rem = true;
        } else {
          job.remaining = Duration::ZERO;
          job.has_paused_rem = false;
        }
        rb.clear_deadline_and_signal(&self.clock);
        (true, false)
      }
    }
  }
  fn pause_job(self: &Arc<Self>, shard: &Arc<Shard>, job_id: u64) -> bool {
    let now = self.now_on_runtime();
    let (paused, should_notify) = {
      let mut inner = lock(&shard.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else { return false };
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
    self.mutate_group(group, |_, inner, slot| {
      let (paused, was_top) = self.pause_slot_locked(inner, slot, now);
      (paused, None, paused && was_top && inner.take_notify_token(), None)
    })
  }
  #[inline]
  fn resume_slot_locked(&self, shard: &Shard, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> Option<(Option<u64>, bool, Option<EvictedJob>)> {
    let job = inner.get_slot_mut(slot).filter(|j| j.state.is_active() && j.state.is_paused())?;
    let prev = job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
    if job.state.defers_schedule_while_running(prev) {
      if let JobBody::Repeat(rb) = &mut job.body {
        rb.logical_deadline = Some(now);
        rb.bump_schedule_epoch();
        rb.ctrl.signal_change();
      }
      return Some((None, false, None));
    }
    let saved_rem = job.has_paused_rem.then_some(job.remaining);
    job.has_paused_rem = false;
    job.remaining = Duration::ZERO;
    match &job.body {
      JobBody::After(_) => Some(inner.schedule_after_or_evict(shard, slot, now, now_ms, saved_rem.unwrap_or(Duration::ZERO))),
      JobBody::Repeat(rb) => {
        let next_sched = match &rb.spec {
          RepeatSpec::Every { period } => NextSchedule::Delay { delay: saved_rem.unwrap_or(*period), logical: None },
          RepeatSpec::Cron(_) => saved_rem.map_or(NextSchedule::Cron(now_ms), |delay| NextSchedule::Delay { delay, logical: now.checked_add(delay) }),
        };
        Some((None, false, inner.schedule_repeat_slot(shard, slot, now, now_ms, next_sched)))
      }
    }
  }
  fn resume_job(self: &Arc<Self>, shard: &Arc<Shard>, job_id: u64) -> bool {
    let (now, now_ms) = self.now_and_ms_on_runtime();
    let (spawn_driver, should_notify, evicted) = {
      let mut inner = lock(&shard.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else { return false };
      let Some(res) = self.resume_slot_locked(shard, &mut inner, slot, now, now_ms) else { return false };
      res
    };
    if let Some(ev) = evicted {
      drop_evicted(Some(self), [ev]);
    }
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(shard.index, spawn_driver);
    }
    true
  }
  fn resume_group(self: &Arc<Self>, group: &str) -> usize {
    let (now, now_ms) = self.now_and_ms_on_runtime();
    self.mutate_group(group, |shard, inner, slot| self.resume_slot_locked(shard, inner, slot, now, now_ms).map_or((false, None, false, None), |(dg, n, ev)| (true, dg, n, ev)))
  }
  #[inline]
  fn reschedule_slot_locked(
    self: &Arc<Self>, shard: &Shard, inner: &mut ShardInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64,
  ) -> Result<(Option<u64>, bool, Option<EvictedJob>), ScheduleError> {
    ensure!(!shard.draining.load(Ordering::Acquire), ScheduleError::Draining);
    let job = inner.get_slot_mut(slot).ok_or(ScheduleError::UnsupportedReschedule)?;
    let flags = job.state.flags.load(Ordering::Acquire);
    ensure!(flags & (FLAG_CANCELLED | FLAG_FINISHED | FLAG_STOPPED) == 0 && !job.state.signal.is_aborted() && is_context_live(&job.ctx), ScheduleError::UnsupportedReschedule);
    let is_after = matches!(job.body, JobBody::After(_));
    let was_wc = is_wall_clock_repeat(&job.body, job.state.opts());
    let (next_sched, paused_rem) = match (&mut job.body, schedule) {
      (JobBody::After(fut), TimerSchedule::After(delay)) => {
        ensure!(fut.is_some() && flags & FLAG_RUNNING == 0 && job.trigger_pending == 0, ScheduleError::UnsupportedReschedule);
        (NextSchedule::Delay { delay, logical: None }, Some(delay))
      }
      (JobBody::Repeat(rb), TimerSchedule::Every(period)) => {
        let period = period.max(MIN_INTERVAL);
        match &mut rb.spec {
          RepeatSpec::Every { period: cur } => *cur = period,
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
    let is_now_wc = is_wall_clock_repeat(&job.body, job.state.opts());
    job.trigger_pending = 0;
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.logical_deadline = None;
    }
    let paused_or_running = (flags & FLAG_PAUSED != 0) || job.state.defers_schedule_while_running(flags);
    if paused_or_running {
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
        if flags & FLAG_PAUSED == 0 {
          rb.logical_deadline = Some(now);
        }
        rb.clear_deadline_and_signal(&self.clock);
      }
    } else {
      job.remaining = Duration::ZERO;
      job.has_paused_rem = false;
    }
    if was_wc != is_now_wc {
      inner.wall_clock_repeat_jobs = if is_now_wc { inner.wall_clock_repeat_jobs + 1 } else { inner.wall_clock_repeat_jobs - 1 };
    }
    if paused_or_running {
      Ok((None, false, None))
    } else if is_after {
      let delay = if let NextSchedule::Delay { delay, .. } = next_sched { delay } else { Duration::ZERO };
      Ok(inner.schedule_after_or_evict(shard, slot, now, now_ms, delay))
    } else {
      Ok((None, false, inner.schedule_repeat_slot(shard, slot, now, now_ms, next_sched)))
    }
  }
  fn reschedule_in_shard(self: &Arc<Self>, shard: &Arc<Shard>, job_id: u64, schedule: TimerSchedule, require_active: bool) -> Result<bool, ScheduleError> {
    let (now, now_ms) = self.now_and_ms_on_runtime();
    let mut evicted = None;
    let res = self.run_drained_shard(shard, |shard, inner| match inner.get_by_id(job_id).filter(|(_, j)| !require_active || j.state.is_active()).map(|(s, _)| s) {
      Some(slot) => match self.reschedule_slot_locked(shard, inner, slot, schedule, now, now_ms) {
        Ok((dg, notify, ev)) => {
          evicted = ev;
          (Ok(true), (), dg, notify)
        }
        Err(err) => (Err(err), (), None, false),
      },
      None if require_active => (Ok(false), (), None, false),
      None => (Err(ScheduleError::UnsupportedReschedule), (), None, false),
    });
    if let Some(ev) = evicted {
      drop_evicted(Some(self), [ev]);
    }
    res
  }
  fn reschedule_by_name(self: &Arc<Self>, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    match lock(&self.by_name).get(name).copied() {
      Some(id) => self.reschedule_in_shard(self.shard_for_id(id), id, schedule, true),
      None => Ok(false),
    }
  }
  fn trigger_job(self: &Arc<Self>, shard: &Arc<Shard>, job_id: u64) -> bool {
    ret_if!(shard.draining.load(Ordering::Acquire), false);
    let (spawn_driver, should_notify) = {
      let mut inner = lock(&shard.inner);
      ret_if!(shard.draining.load(Ordering::Acquire), false);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.has_flag(FLAG_STOPPED) && !j.state.has_reached_max_runs()) else {
        return false;
      };
      let is_running = job.state.has_flag(FLAG_RUNNING);
      match &job.body {
        JobBody::After(f) => {
          ret_if!(is_running || job.trigger_pending != 0 || f.is_none(), false);
          job.trigger_pending = 1;
          inner.immediate_triggers.push_back(job_id);
          let dg = inner.ensure_driver_gen(shard);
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
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(shard.index, spawn_driver);
    }
    true
  }
  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let shard = self.shard_for_id(job_id);
    let (_, evicted) = state.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
    let _ = self.clear_running(state);
    if !evicted {
      shard.remove_job_fast(job_id, true);
    }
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
    self.shards.iter().for_each(|s| s.draining.store(true, Ordering::Release));
    self.drain_notify.notify_waiters();
    let mut all_evicted = Vec::new();
    let mut all_pending = Vec::new();
    for shard in &self.shards {
      let mut pending_ids = Vec::new();
      shard.take_pending_evictions(&mut pending_ids);
      let should_notify = {
        let mut inner = lock(&shard.inner);
        inner.evict_ids(&pending_ids, shard, &mut all_pending);
        inner.immediate_triggers.clear();
        let mut cur = inner.active_head;
        while cur != NONE_SLOT {
          let slot = cur as usize;
          let Some(Slot::Occupied(j)) = inner.slots.get(slot) else { break };
          let next = j.links[LIST_ACTIVE].1;
          let is_running = j.state.has_flag(FLAG_RUNNING);
          if !is_running {
            j.state.set_removal_reason(TimerRemovalReason::Drained);
            all_evicted.extend(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev));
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
    drop_evicted(Some(self), all_pending);
    drop_evicted(Some(self), all_evicted);
    if self.active_tasks.load(Ordering::Acquire) == 0 {
      self.prune_if_idle();
    }
    if self.wait_idle_inner(timeout).await {
      DrainOutcome::Idle
    } else {
      match self.running_count.load(Ordering::Acquire) {
        0 => DrainOutcome::Idle,
        remaining => DrainOutcome::TimedOut { remaining },
      }
    }
  }
  /// Strict global lock order: `SCHEDULERS` -> `Scheduler::by_name` -> `Scheduler::fiber_meta` -> `Shard::inner[0..SHARD_COUNT]`.
  fn prune_if_idle(self: &Arc<Self>) {
    let is_busy = || self.removed.load(Ordering::Acquire) || self.active_tasks.load(Ordering::Acquire) != 0 || self.total_live_slots() != 0;
    ret_if!(is_busy());
    let mut map = lock(&SCHEDULERS);
    ret_if!(is_busy());
    let mut by_name = lock(&self.by_name);
    let mut fiber_meta = lock(&self.fiber_meta);
    let mut guards = Vec::with_capacity(SHARD_COUNT);
    for shard in &self.shards {
      let inner = lock(&shard.inner);
      ret_if!(inner.active_driver.is_some() || !inner.is_empty());
      guards.push(inner);
    }
    ret_if!(self.active_tasks.load(Ordering::Acquire) != 0);
    let mut dropped_metas = Vec::new();
    for inner in &mut guards {
      inner.heap.clear();
      inner.immediate_triggers.clear();
      inner.groups.clear();
      dropped_metas.extend(inner.cached_fiber.take().map(|(_, meta)| meta));
      inner.removed = true;
    }
    dropped_metas.extend(fiber_meta.drain().map(|(_, meta)| meta));
    by_name.clear();
    if map.get(&self.runtime_id).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.runtime_id);
      self.removed.store(true, Ordering::Release);
    }
    drop((guards, fiber_meta, by_name, map, dropped_metas));
  }
}

#[inline]
fn walk_group_slots(inner: &mut ShardInner, group: &str, mut f: impl FnMut(&mut ShardInner, usize)) {
  let Some(mut cur) = inner.groups.get(group).map(|e| e.head) else { return };
  while cur != NONE_SLOT {
    let slot = cur as usize;
    let Some(Slot::Occupied(j)) = inner.slots.get(slot) else { break };
    cur = j.links[LIST_GROUP].1;
    f(inner, slot);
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
  let misfire = state.opts().and_then(|o| o.misfire);
  let buffer_one = state.overlap_policy() == OverlapPolicy::BufferOne;
  match spec {
    RepeatSpec::Every { period } => {
      let period = *period;
      let (delay, logical) = if was_rescheduled || due_deadline.is_none() {
        (period, now.checked_add(period))
      } else {
        let due = due_deadline.unwrap_or(now);
        match due.checked_add(period) {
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
        }
      };
      NextSchedule::Delay { delay, logical }
    }
    RepeatSpec::Cron(cron_state) => {
      let policy = misfire.unwrap_or(MisfirePolicy::Skip);
      if !was_rescheduled
        && (policy == MisfirePolicy::FireOnceNow || buffer_one)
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
      NextSchedule::Cron(if was_rescheduled {
        now_ms
      } else if policy == MisfirePolicy::Burst {
        cron_target_ms.unwrap_or(now_ms)
      } else {
        cron_target_ms.map_or(now_ms, |t| t.max(now_ms))
      })
    }
  }
}

fn prepare_after_dispatch_slot(inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool) -> (Option<OneshotDispatch>, bool, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else { return (None, false, None) };
  if is_manual_trigger && (job.state.is_cancelled() || !is_context_live(&job.ctx)) {
    if !is_context_live(&job.ctx) || job.state.signal.is_aborted() {
      job.state.set_removal_reason(TimerRemovalReason::FiberDisposed);
    }
    return (None, false, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev));
  }
  ret_if!(job.state.has_flag(FLAG_RUNNING), (None, false, None));
  if job.state.has_reached_max_runs() {
    job.state.set_removal_reason(TimerRemovalReason::MaxRuns);
    return (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED).map(|(ev, _)| ev));
  }
  if !is_manual_trigger {
    if !job.has_paused_rem && !job.remaining.is_zero() {
      let rem = job.remaining;
      inner.schedule_chunk(slot, now, rem);
      return (None, false, None);
    }
    if let Some(start) = job.state.opts().and_then(|o| o.start_at_ms)
      && now_ms < start
    {
      inner.schedule_chunk(slot, now, Duration::from_millis((start - now_ms) as u64));
      return (None, false, None);
    }
    ret_if!(!job.state.is_within_end_at(now_ms), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED).map(|(ev, _)| ev)));
    job.remaining = Duration::ZERO;
    job.has_paused_rem = false;
  }
  let JobBody::After(task_slot) = &mut job.body else { return (None, false, None) };
  let Some(task) = task_slot.take() else { return (None, false, None) };
  let scheduled_ms = if is_manual_trigger { now_ms } else { load_ts(&job.state.next_run_ms).unwrap_or(now_ms) };
  job.state.set_next_run_ms(None);
  let newly_running = job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0;
  let run_number = job.state.record_run(now_ms);
  let state = Arc::clone(&job.state);
  let ctx = job.ctx.clone();
  if is_manual_trigger {
    inner.heap_remove_slot(slot);
  }
  let dispatched = match task {
    AfterTask::ZeroArg(fut) => DispatchedTask::ZeroArg(fut),
    AfterTask::WithContext(factory) => {
      let dl = state.opts().and_then(|o| o.run_timeout).and_then(|d| now.checked_add(d));
      DispatchedTask::WithContext(factory, JobContext::new(&state, run_number, scheduled_ms, now_ms, is_manual_trigger, dl))
    }
  };
  (Some(OneshotDispatch { state, ctx, run_number, fire_time_ms: now_ms, is_manual_trigger, task: dispatched }), newly_running, None)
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
#[inline]
fn compute_backoff_delay(initial_delay: Duration, max_delay: Duration, multiplier: u32, consecutive_failures: u64) -> Duration {
  let exp = consecutive_failures.saturating_sub(1);
  let mut delay = initial_delay.min(max_delay);
  ret_if!(multiplier <= 1 || exp == 0 || delay >= max_delay, delay);
  for _ in 0..exp {
    delay = delay.saturating_mul(multiplier).min(max_delay);
    ret_if!(delay >= max_delay, delay);
  }
  delay
}
#[inline]
fn poll_once_caught(cx: &mut std::task::Context<'_>, poll_once: &mut impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>) -> Poll<RunOutcome> {
  match std::panic::catch_unwind(AssertUnwindSafe(|| poll_once(cx))) {
    Ok(p) => p,
    Err(payload) => Poll::Ready(RunOutcome::Panicked(payload)),
  }
}
enum GuardedPoll<I> {
  Outcome(RunOutcome),
  Interrupt(I),
}
async fn finish_cooperative_cancel(job_ctx: Option<&JobContext>, grace: Option<Duration>, poll_once: &mut impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>) {
  let Some(ctx) = job_ctx else { return };
  ctx.cancel();
  if std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, poll_once))).await.is_ready() {
    return;
  }
  if let Some(d) = grace.filter(|d| !d.is_zero()) {
    let _ = tokio::time::timeout(d, std::future::poll_fn(|cx| poll_once_caught(cx, poll_once))).await;
  }
}
async fn run_guarded_poll_with_interrupt<I>(
  sched: &Scheduler, st: &JobState, task_ctx: &Context, timeout_at: Option<(Duration, Instant)>, job_ctx: Option<&JobContext>,
  mut poll_once: impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>, mut poll_interrupt: impl FnMut(&mut std::task::Context<'_>) -> Poll<I>,
) -> GuardedPoll<I> {
  if st.is_cancelled() || !is_context_live(task_ctx) {
    finish_cooperative_cancel(job_ctx, st.cancel_grace_period(), &mut poll_once).await;
    return GuardedPoll::Outcome(RunOutcome::Cancelled);
  }
  if let Some((d, dl)) = timeout_at
    && Instant::now() >= dl
  {
    finish_cooperative_cancel(job_ctx, st.cancel_grace_period(), &mut poll_once).await;
    return GuardedPoll::Outcome(RunOutcome::TimedOut(d));
  }
  if let Some(jctx) = job_ctx
    && sched.draining.load(Ordering::Acquire)
  {
    jctx.cancel();
  }
  if let Poll::Ready(out) = std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut poll_once))).await {
    return GuardedPoll::Outcome(out);
  }
  let mut notified = pin!(st.notify.get_or_init(|| Box::new(Notify::new())).notified());
  notified.as_mut().enable();
  fence(Ordering::SeqCst);
  if st.is_cancelled() || !is_context_live(task_ctx) {
    finish_cooperative_cancel(job_ctx, st.cancel_grace_period(), &mut poll_once).await;
    return GuardedPoll::Outcome(RunOutcome::Cancelled);
  }
  let mut aborted = pin!(st.signal.aborted());
  let mut drain_notified = pin!(sched.drain_notify.notified());
  if job_ctx.is_some() {
    drain_notified.as_mut().enable();
    if let Some(jctx) = job_ctx
      && sched.draining.load(Ordering::Acquire)
    {
      jctx.cancel();
    }
  }
  let mut timeout = pin!(async {
    match timeout_at {
      Some((_, dl)) => tokio::time::sleep_until(dl).await,
      None => std::future::pending::<()>().await,
    }
  });
  let mut register_only = true;
  let res = std::future::poll_fn(|cx| {
    ret_if!(notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready(), Poll::Ready(GuardedPoll::Outcome(RunOutcome::Cancelled)));
    if let Some((d, _)) = timeout_at
      && timeout.as_mut().poll(cx).is_ready()
    {
      return Poll::Ready(GuardedPoll::Outcome(RunOutcome::TimedOut(d)));
    }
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
  .await;
  if matches!(res, GuardedPoll::Outcome(RunOutcome::Cancelled | RunOutcome::TimedOut(_))) {
    finish_cooperative_cancel(job_ctx, st.cancel_grace_period(), &mut poll_once).await;
  }
  res
}
async fn run_guarded_poll(
  sched: &Scheduler, st: &JobState, task_ctx: &Context, timeout_at: Option<(Duration, Instant)>, job_ctx: Option<&JobContext>, poll_once: impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>,
) -> RunOutcome {
  let timeout_at = timeout_at.or_else(|| st.opts().and_then(|o| o.run_timeout).and_then(|d| Instant::now().checked_add(d).map(|dl| (d, dl))));
  match run_guarded_poll_with_interrupt(sched, st, task_ctx, timeout_at, job_ctx, poll_once, |_| Poll::<std::convert::Infallible>::Pending).await {
    GuardedPoll::Outcome(out) => out,
    GuardedPoll::Interrupt(never) => match never {},
  }
}
#[inline]
fn eval_oneshot_outcome(clock: &VirtualClock, ctx: &Context, state: &JobState, run_number: u64, started_at: Instant, ended_at: Instant, outcome: RunOutcome) -> bool {
  match outcome {
    RunOutcome::Completed => {
      let duration = ended_at.saturating_duration_since(started_at);
      state.record_success(duration);
      emit_completed(ctx, state, run_number, clock.now_ms_at(ended_at), duration);
      if !state.is_cancelled() {
        state.set_removal_reason(TimerRemovalReason::Completed);
        true
      } else {
        false
      }
    }
    RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
      let _ = report_and_record_failure(clock, ctx, state, "timer after", run_number, (started_at, ended_at), outcome);
      if !state.is_cancelled() {
        state.set_removal_reason(TimerRemovalReason::FailureStopped);
      }
      false
    }
    RunOutcome::Cancelled => false,
  }
}
fn report_and_record_failure(clock: &VirtualClock, task_ctx: &Context, state: &JobState, label: &str, run_number: u64, (started_at, now): (Instant, Instant), outcome: RunOutcome) -> u64 {
  enum LazyFailureReason {
    Error(CoreError),
    Panic(CoreError),
    Timeout(Duration),
  }
  let lazy_reason = match outcome {
    RunOutcome::Failed(err) => {
      let cloned = err.clone();
      task_ctx.report_error(err);
      LazyFailureReason::Error(cloned)
    }
    RunOutcome::Panicked(payload) => {
      let err = CoreError::from_panic(payload, label);
      let cloned = err.clone();
      task_ctx.report_error(err);
      LazyFailureReason::Panic(cloned)
    }
    RunOutcome::TimedOut(d) => {
      report_timeout(task_ctx, state, label, d);
      LazyFailureReason::Timeout(d)
    }
    RunOutcome::Completed | RunOutcome::Cancelled => return 0,
  };
  let err_ts_ms = clock.now_ms_at(now);
  let duration = now.saturating_duration_since(started_at);
  let streak = state.record_failure(err_ts_ms, duration);
  emit_failed(task_ctx, state, run_number, err_ts_ms, duration, streak, || match lazy_reason {
    LazyFailureReason::Error(err) => TimerFailureReason::Error(err.to_string()),
    LazyFailureReason::Panic(err) => TimerFailureReason::Panic(err.to_string()),
    LazyFailureReason::Timeout(d) => TimerFailureReason::Timeout(d),
  });
  streak
}
fn spawn_pending_oneshot(
  sched: &Arc<Scheduler>, state: Arc<JobState>, ctx: Context, run_number: u64, timing: (Instant, Option<(Duration, Instant)>), job_ctx: Option<JobContext>, mut fut: TaskFuture,
) {
  let (started_at, timeout_at) = timing;
  let sched_clone = Arc::clone(sched);
  let task_ctx = ctx.clone();
  let guard_state = Arc::clone(&state);
  match ctx.fiber().task(async move {
    let mut exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, ctx: task_ctx, completed_normally: false };
    let outcome = run_guarded_poll(&exit_guard.sched, &exit_guard.state, &exit_guard.ctx, timeout_at, job_ctx.as_ref(), |cx| fut.poll_outcome(cx)).await;
    exit_guard.completed_normally = eval_oneshot_outcome(&exit_guard.sched.clock, &exit_guard.ctx, &exit_guard.state, run_number, started_at, Instant::now(), outcome);
  }) {
    Ok(tracked) => {
      sched.runtime.spawn(tracked);
    }
    Err(_) => sched.cancel_running_job(&state, state.id),
  }
}
fn eval_repeat_disposition(clock: &VirtualClock, ctx: &Context, state: &JobState, label: &str, run_number: u64, timing: (Instant, Instant), outcome: RunOutcome) -> Option<RepeatDisposition> {
  let (started_at, ended_at) = timing;
  match outcome {
    RunOutcome::Completed => {
      let duration = ended_at.saturating_duration_since(started_at);
      state.record_success(duration);
      emit_completed(ctx, state, run_number, clock.now_ms_at(ended_at), duration);
      (!state.is_cancelled()).then_some(RepeatDisposition::Continue)
    }
    RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
      let streak = report_and_record_failure(clock, ctx, state, label, run_number, (started_at, ended_at), outcome);
      ret_if!(state.is_cancelled(), None);
      let opts = state.opts();
      if opts.and_then(|o| o.max_consecutive_failures).is_some_and(|max| streak >= max) {
        state.set_removal_reason(TimerRemovalReason::FailureStopped);
        return Some(RepeatDisposition::StopFinished);
      }
      Some(match opts.and_then(|o| o.failure_policy).unwrap_or(FailurePolicy::Continue) {
        FailurePolicy::Continue => RepeatDisposition::Continue,
        FailurePolicy::StopOnError => {
          state.set_removal_reason(TimerRemovalReason::FailureStopped);
          RepeatDisposition::StopFinished
        }
        FailurePolicy::Backoff { initial_delay, max_delay, multiplier } => RepeatDisposition::Backoff(compute_backoff_delay(initial_delay, max_delay, multiplier, streak), streak),
      })
    }
    RunOutcome::Cancelled => None,
  }
}

enum RepeatWake {
  Ctrl,
  Abort,
  Sleep,
}
#[inline(always)]
async fn wait_repeat_wake<'a>(
  ctrl: &'a RepeatControl, ctrl_notified: &mut Pin<&mut tokio::sync::futures::Notified<'a>>, aborted: &mut Pin<&mut impl Future<Output = ()>>, mut sleep: Option<&mut Pin<&mut tokio::time::Sleep>>,
) -> RepeatWake {
  let wake = std::future::poll_fn(|cx| {
    if ctrl_notified.as_mut().poll(cx).is_ready() {
      Poll::Ready(RepeatWake::Ctrl)
    } else if aborted.as_mut().poll(cx).is_ready() {
      Poll::Ready(RepeatWake::Abort)
    } else if let Some(s) = sleep.as_deref_mut()
      && s.as_mut().poll(cx).is_ready()
    {
      Poll::Ready(RepeatWake::Sleep)
    } else {
      Poll::Pending
    }
  })
  .await;
  if matches!(wake, RepeatWake::Ctrl) {
    ctrl_notified.set(ctrl.notify.notified());
    ctrl_notified.as_mut().enable();
  }
  wake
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
    if self.sched.running_count.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.sched.idle_notify.notify_waiters();
    }
    self.sched.active_tasks.fetch_sub(1, Ordering::AcqRel);
    self.sched.prune_if_idle();
  }
}
async fn drain_allow_all_in_flight<'a>(
  sched: &Scheduler, state: &JobState, ctx: &Context, ctrl: &'a RepeatControl, ctrl_notified: &mut Pin<&mut tokio::sync::futures::Notified<'a>>, aborted: &mut Pin<&mut impl Future<Output = ()>>,
) -> bool {
  state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
  state.set_next_run_ms(None);
  ctrl.set_deadline(&sched.clock, None);
  while ctrl.in_flight.load(Ordering::SeqCst) > 0 {
    ret_if!(state.is_cancelled() || !is_context_live(ctx), true);
    ret_if!(matches!(wait_repeat_wake(ctrl, ctrl_notified, aborted, None).await, RepeatWake::Abort), true);
  }
  state.is_cancelled() || !is_context_live(ctx)
}
fn apply_allow_all_backoff(sched: &Scheduler, state: &JobState, delay: Duration, streak: u64) {
  let shard = sched.shard_for_id(state.id);
  let mut inner = lock(&shard.inner);
  let Some((_, job)) = inner.get_mut_by_id(state.id) else { return };
  ret_if!(shard.draining.load(Ordering::Acquire) || job.state.is_cancelled() || job.state.has_flag(FLAG_FINISHED | FLAG_STOPPED) || !is_context_live(&job.ctx));
  let cur_streak = job.state.consecutive_failures.load(Ordering::Acquire);
  ret_if!(cur_streak == 0 || cur_streak > streak);
  if let JobBody::Repeat(rb) = &mut job.body {
    clear_cron_target(&mut rb.spec);
  }
  if job.state.is_paused() {
    job.remaining = delay;
    job.has_paused_rem = true;
    job.state.set_next_run_ms(None);
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.clear_deadline_and_signal(&sched.clock);
    }
    return;
  }
  let now = Instant::now();
  let now_ms = sched.clock.now_ms_at(now);
  let next_sched = NextSchedule::Delay { delay, logical: now.checked_add(delay) };
  let planned = match &mut job.body {
    JobBody::Repeat(rb) => rb.spec.plan(&job.state, now, now_ms, next_sched),
    JobBody::After(_) => None,
  };
  if let Some(plan) = planned {
    job.apply_repeat_plan(&plan, &sched.clock, false);
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.backoff_override = Some((plan.chunk_deadline, plan.target_ms));
      rb.bump_schedule_epoch();
      rb.ctrl.signal_change();
    }
  } else {
    job.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
    job.state.set_next_run_ms(None);
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.clear_deadline_and_signal(&sched.clock);
    }
  }
}
fn spawn_allow_all_run<Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  target: (&Arc<Scheduler>, &Arc<JobState>, &Context, &Arc<RepeatControl>), label: &'static str, run_number: u64, timing: (Instant, Option<(Duration, Instant)>), job_ctx: Option<JobContext>, fut: Fut,
) -> bool {
  let (sched, state, ctx, ctrl) = target;
  let (started_at, timeout_at) = timing;
  sched.active_tasks.fetch_add(1, Ordering::AcqRel);
  sched.running_count.fetch_add(1, Ordering::AcqRel);
  ctrl.in_flight.fetch_add(1, Ordering::AcqRel);
  state.flags.fetch_or(FLAG_RUNNING, Ordering::Release);
  let guard = AllowAllRunGuard { sched: Arc::clone(sched), state: Arc::clone(state), ctrl: Arc::clone(ctrl) };
  let task_ctx = ctx.clone();
  match ctx.fiber().task(async move {
    let run_guard = guard;
    let mut fut = pin!(fut);
    let outcome = run_guarded_poll(&run_guard.sched, &run_guard.state, &task_ctx, timeout_at, job_ctx.as_ref(), |cx| fut.as_mut().poll(cx).map(IntoRunOutcome::into_run_outcome)).await;
    match eval_repeat_disposition(&run_guard.sched.clock, &task_ctx, &run_guard.state, label, run_number, (started_at, Instant::now()), outcome) {
      Some(RepeatDisposition::StopFinished) => {
        run_guard.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
        run_guard.state.set_next_run_ms(None);
        run_guard.ctrl.signal_change();
      }
      Some(RepeatDisposition::Backoff(delay, streak)) => {
        apply_allow_all_backoff(&run_guard.sched, &run_guard.state, delay, streak);
      }
      Some(RepeatDisposition::Continue) | None => {}
    }
  }) {
    Ok(tracked) => {
      sched.runtime.spawn(tracked);
      true
    }
    Err(_) => false,
  }
}

#[inline]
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
  drop(run);
  true
}
enum RepeatWait {
  Wake(RepeatWake),
  Finished(RunOutcome),
}
async fn wait_repeat_or_poll<'a, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  env: (&Scheduler, &JobState, &Context), ctrl: &'a RepeatControl, ctrl_notified: &mut Pin<&mut tokio::sync::futures::Notified<'a>>, aborted: &mut Pin<&mut impl Future<Output = ()>>,
  mut sleep: Option<&mut Pin<&mut tokio::time::Sleep>>, active_run: Option<&mut ActiveCancelOther<Fut>>,
) -> RepeatWait {
  let (sched, state, ctx) = env;
  let Some(run) = active_run else {
    return RepeatWait::Wake(wait_repeat_wake(ctrl, ctrl_notified, aborted, sleep).await);
  };
  match run_guarded_poll_with_interrupt(
    sched,
    state,
    ctx,
    run.timeout_at,
    run.job_ctx.as_ref(),
    |cx| run.fut.as_mut().poll(cx).map(IntoRunOutcome::into_run_outcome),
    |cx| {
      if ctrl_notified.as_mut().poll(cx).is_ready() {
        Poll::Ready(RepeatWake::Ctrl)
      } else if let Some(s) = sleep.as_deref_mut()
        && s.as_mut().poll(cx).is_ready()
      {
        Poll::Ready(RepeatWake::Sleep)
      } else {
        Poll::Pending
      }
    },
  )
  .await
  {
    GuardedPoll::Outcome(out) => RepeatWait::Finished(out),
    GuardedPoll::Interrupt(wake) => {
      if matches!(wake, RepeatWake::Ctrl) {
        ctrl_notified.set(ctrl.notify.notified());
        ctrl_notified.as_mut().enable();
      }
      RepeatWait::Wake(wake)
    }
  }
}

struct RepeatCursor {
  chunk: Option<Instant>,
  rem: Duration,
  logical: Option<Instant>,
  target_ms: Option<i64>,
}
impl RepeatCursor {
  #[inline]
  fn clear(&mut self) {
    self.chunk = None;
    self.rem = Duration::ZERO;
    self.logical = None;
    self.target_ms = None;
  }
  #[inline]
  fn apply(&mut self, plan: &RepeatPlan) {
    self.chunk = plan.chunk_deadline;
    self.rem = plan.extra_remaining;
    self.logical = plan.logical_deadline;
    self.target_ms = plan.target_ms;
  }
  #[inline]
  fn set_chunk(&mut self, now: Instant, delay: Duration, clock: &VirtualClock, ctrl: &RepeatControl, update_ctrl: bool) -> Option<Instant> {
    let (dl, rem) = split_sleep_chunk(now, delay);
    self.chunk = dl;
    self.rem = rem;
    if update_ctrl {
      ctrl.set_deadline(clock, dl);
    }
    dl
  }
  #[inline]
  fn plan_next(&mut self, spec: &mut RepeatSpec, state: &JobState, at: (Instant, i64), resched: bool, prev: (Option<Instant>, Option<i64>)) -> Option<RepeatPlan> {
    let (now, now_ms) = at;
    let (due, cron_t) = prev;
    let next = compute_next_repeat_schedule(spec, state, now, now_ms, resched, due, cron_t);
    let plan = spec.plan(state, now, now_ms, next)?;
    self.apply(&plan);
    Some(plan)
  }
  #[inline]
  fn realign_drift(&mut self, spec: &RepeatSpec, state: &JobState, clock: &VirtualClock, ctrl: &RepeatControl, at: (Instant, i64), update_ctrl: bool) {
    let (now, now_ms) = at;
    match spec {
      RepeatSpec::Cron(cs) if cs.next_target_ms != NONE_TS => {
        let delay = if !state.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(cs.next_target_ms.saturating_sub(now_ms).max(0) as u64) };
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

async fn abort_if_cancelled<Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  state: &JobState, ctx: &Context, active_run: &mut Option<ActiveCancelOther<Fut>>, guard: &mut RepeatLoopGuard,
) -> bool {
  if check_cancelled_or_disposed(state, ctx) {
    let _ = cancel_active_run(active_run, state.cancel_grace_period()).await;
    guard.cancelled = true;
    true
  } else {
    false
  }
}

async fn repeat_loop<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(mut guard: RepeatLoopGuard, ctx: Context, init: RepeatInit, mut task: T) {
  let RepeatInit { ctrl, mut spec, plan: initial_plan, drift_ms: mut local_drift_ms } = init;
  let sched = Arc::clone(&guard.sched);
  let state = Arc::clone(&guard.state);
  let shard = &sched.shards[shard_index_from_id(state.id)];
  let overlap = state.overlap_policy();
  let mut cur = RepeatCursor { chunk: initial_plan.chunk_deadline, rem: initial_plan.extra_remaining, logical: initial_plan.logical_deadline, target_ms: initial_plan.target_ms };
  let mut local_epoch = 0u64;
  let mut local_schedule_epoch = 0u64;
  let mut carried_now: Option<(Instant, i64)> = None;
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let mut ctrl_notified = pin!(ctrl.notify.notified());
  ctrl_notified.as_mut().enable();
  let mut aborted = pin!(state.signal.aborted());
  let mut active_run: Option<ActiveCancelOther<Fut>> = None;
  loop {
    if abort_if_cancelled(&state, &ctx, &mut active_run, &mut guard).await {
      return;
    }
    if should_stop_repeat(&state, shard, None, true) {
      if active_run.is_some() {
        cur.clear();
        state.set_next_run_ms(None);
        local_epoch = ctrl.epoch.load(Ordering::Acquire);
      } else {
        break;
      }
    }
    let mut is_manual_trigger = false;
    let mut due_deadline = None;
    let mut cron_target_ms = None;
    let mut started_at_opt = None;
    let mut run_number = 0u64;
    let mut scheduled_ms = 0i64;
    let mut fire_time_ms = 0i64;
    let mut finished_run = None;
    if ctrl.epoch.load(Ordering::Acquire) != local_epoch {
      carried_now = None;
      let mut sync_evicted = None;
      let mut ctrl_anchor = None;
      let (should_exit, stop_allow_all, synced_active, schedule_changed) = {
        let mut inner = lock(&shard.inner);
        let Some((slot, job)) = inner.get_mut_by_id(state.id) else { return };
        let epoch_now = ctrl.epoch.load(Ordering::Acquire);
        if check_cancelled_or_disposed(&job.state, &job.ctx) {
          guard.cancelled = true;
          sync_evicted = inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev);
          (true, false, false, false)
        } else if active_run.is_none() && should_stop_repeat(&job.state, shard, None, true) {
          if overlap == OverlapPolicy::AllowAll {
            (false, true, false, false)
          } else {
            guard.cancelled = false;
            sync_evicted = inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev);
            (true, false, false, false)
          }
        } else {
          let mut schedule_changed = false;
          if let JobBody::Repeat(rb) = &mut job.body
            && rb.schedule_epoch != local_schedule_epoch
          {
            schedule_changed = true;
            local_schedule_epoch = rb.schedule_epoch;
            spec = rb.spec.clone();
            if active_run.is_some() {
              ctrl_anchor = rb.logical_deadline.take();
            } else {
              if let Some((dl, target_ms)) = rb.backoff_override.take() {
                cur.chunk = dl;
                cur.target_ms = target_ms;
                rb.ctrl.set_deadline(&sched.clock, dl);
                job.state.set_next_run_ms(target_ms);
              } else {
                cur.chunk = rb.ctrl.load_deadline(&sched.clock);
                cur.target_ms = load_ts(&job.state.next_run_ms);
              }
              cur.logical = rb.logical_deadline;
            }
          }
          if schedule_changed && active_run.is_none() {
            cur.rem = job.remaining;
          }
          if job.trigger_pending > 0 && !job.state.has_reached_max_runs() {
            job.trigger_pending -= 1;
            is_manual_trigger = true;
            if overlap != OverlapPolicy::AllowAll && active_run.is_none() {
              sched.mark_running(&job.state);
              guard.running_cleared = false;
            }
            let now_ms = sched.clock.now_ms_at(Instant::now());
            run_number = job.state.record_run(now_ms);
            scheduled_ms = now_ms;
            fire_time_ms = now_ms;
          }
          local_epoch = epoch_now.wrapping_sub(u64::from(job.trigger_pending > 0));
          (false, false, active_run.is_some(), schedule_changed)
        }
      };
      if let Some(ev) = sync_evicted {
        drop_evicted(Some(&sched), [ev]);
      }
      if stop_allow_all {
        break;
      }
      if should_exit {
        let _ = cancel_active_run(&mut active_run, state.cancel_grace_period()).await;
        return;
      }
      if synced_active {
        if is_manual_trigger {
          if schedule_changed {
            cur.clear();
          }
          let _ = cancel_active_run(&mut active_run, state.cancel_grace_period()).await;
        } else {
          if let Some(run) = active_run.as_mut() {
            run.due_deadline = None;
            run.cron_target_ms = None;
          }
          if state.is_paused() || state.has_flag(FLAG_STOPPED) || shard.draining.load(Ordering::Acquire) || state.has_reached_max_runs() {
            cur.clear();
            if ctrl.epoch.load(Ordering::Acquire) == local_epoch {
              state.set_next_run_ms(None);
            }
          } else {
            let anchor = ctrl_anchor.unwrap_or_else(Instant::now);
            if let Some(plan) = cur.plan_next(&mut spec, &state, (anchor, sched.clock.now_ms_at(anchor)), true, (None, None)) {
              if ctrl.epoch.load(Ordering::Acquire) == local_epoch && !state.is_paused() && !state.is_cancelled() {
                state.set_next_run_ms(plan.target_ms);
              }
            } else {
              cur.clear();
              if ctrl.epoch.load(Ordering::Acquire) == local_epoch {
                state.set_next_run_ms(None);
              }
            }
          }
        }
      }
    }
    if !is_manual_trigger {
      let has_active = active_run.is_some();
      let paused = state.is_paused();
      let is_wall_clock = !paused && spec.is_wall_clock(state.opts());
      let (mut now, mut now_ms) = if let Some(pair) = carried_now.take().filter(|_| !paused && !is_wall_clock) {
        pair
      } else {
        let n = Instant::now();
        let nms = if paused {
          0
        } else if is_wall_clock {
          let (nms, drift) = sched.clock.resync_now_ms_at(n);
          if drift != local_drift_ms {
            local_drift_ms = drift;
            cur.realign_drift(&spec, &state, &sched.clock, &ctrl, (n, nms), !has_active);
          }
          nms
        } else {
          sched.clock.now_ms_at(n)
        };
        (n, nms)
      };
      let wait_dl = (!paused).then_some(cur.chunk).flatten();
      let should_wait = if let Some(dl) = wait_dl { has_active || dl > now } else { paused || has_active || ctrl.epoch.load(Ordering::Acquire) == local_epoch };
      if !should_wait && wait_dl.is_none() {
        continue;
      }
      if should_wait {
        let sleep_opt = wait_dl.map(|dl| {
          sleep.as_mut().reset(cap_wall_clock_deadline(now, dl, is_wall_clock));
          &mut sleep
        });
        match wait_repeat_or_poll((&sched, &state, &ctx), &ctrl, &mut ctrl_notified, &mut aborted, sleep_opt, active_run.as_mut()).await {
          RepeatWait::Finished(out) => {
            if let Some(run) = active_run.take() {
              finished_run = Some((run.run_number, run.started_at, run.due_deadline, run.cron_target_ms, run.was_cron_backoff, out));
            }
          }
          RepeatWait::Wake(RepeatWake::Abort) => {
            state.set_removal_reason(TimerRemovalReason::FiberDisposed);
            let _ = cancel_active_run(&mut active_run, state.cancel_grace_period()).await;
            guard.cancelled = true;
            return;
          }
          RepeatWait::Wake(RepeatWake::Ctrl) => continue,
          RepeatWait::Wake(RepeatWake::Sleep) => {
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
        if abort_if_cancelled(&state, &ctx, &mut active_run, &mut guard).await {
          return;
        }
        if should_stop_repeat(&state, shard, None, true) {
          if active_run.is_some() {
            cur.clear();
            state.set_next_run_ms(None);
            continue;
          }
          break;
        }
        if ctrl.epoch.load(Ordering::Acquire) != local_epoch {
          continue;
        }
        if !cur.rem.is_zero() {
          cur.set_chunk(now, cur.rem, &sched.clock, &ctrl, !has_active);
          continue;
        }
        if let Some(start) = state.opts().and_then(|o| o.start_at_ms)
          && now_ms < start
        {
          cur.set_chunk(now, Duration::from_millis((start - now_ms) as u64), &sched.clock, &ctrl, !has_active);
          continue;
        }
        if should_stop_repeat(&state, shard, Some(now_ms), false) {
          if active_run.is_some() {
            cur.clear();
            state.set_next_run_ms(None);
            continue;
          }
          break;
        }
        if let RepeatSpec::Cron(ref cs) = spec
          && cs.next_target_ms != NONE_TS
        {
          let rem_ms = cs.next_target_ms.saturating_sub(now_ms);
          if rem_ms > 0 {
            cur.set_chunk(now, Duration::from_millis(rem_ms as u64), &sched.clock, &ctrl, !has_active);
            continue;
          }
          cron_target_ms = Some(cs.next_target_ms);
        }
        due_deadline = cur.logical.take().or(cur.chunk);
        scheduled_ms = cron_target_ms.or(cur.target_ms).unwrap_or(now_ms);
        fire_time_ms = now_ms;
        let had_active = if active_run.is_some() { cancel_active_run(&mut active_run, state.cancel_grace_period()).await } else { false };
        if !had_active && overlap != OverlapPolicy::AllowAll {
          sched.mark_running(&state);
          guard.running_cleared = false;
        }
        run_number = state.record_run(now_ms);
        started_at_opt = Some(now);
      }
    }
    let (run_number, started_at, outcome, was_cron_backoff) = if let Some((rn, st, due, cron_t, backoff, out)) = finished_run {
      due_deadline = due;
      cron_target_ms = cron_t;
      (rn, st, out, backoff)
    } else {
      let started_at = started_at_opt.unwrap_or_else(Instant::now);
      let timeout_at = state.opts().and_then(|o| o.run_timeout).and_then(|d| started_at.checked_add(d).map(|dl| (d, dl)));
      let job_ctx = T::NEEDS_CTX.then(|| JobContext::new(&state, run_number, scheduled_ms, fire_time_ms, is_manual_trigger, timeout_at.map(|(_, dl)| dl)));
      if overlap == OverlapPolicy::AllowAll && check_cancelled_or_disposed(&state, &ctx) {
        guard.cancelled = true;
        return;
      }
      let invoked = start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || {
        task.call(|| job_ctx.clone().unwrap_or_else(|| JobContext::new(&state, run_number, scheduled_ms, fire_time_ms, is_manual_trigger, timeout_at.map(|(_, dl)| dl))))
      });
      if overlap == OverlapPolicy::AllowAll {
        let label = spec.label();
        let mut stop_after_spawn = false;
        let mut sync_backoff = None;
        let spawned = match invoked {
          StartInvoke::Cancelled => {
            guard.cancelled = true;
            return;
          }
          StartInvoke::Ready(fut) => spawn_allow_all_run((&sched, &state, &ctx, &ctrl), label, run_number, (started_at, timeout_at), job_ctx, fut),
          StartInvoke::Panicked(payload) => match eval_repeat_disposition(&sched.clock, &ctx, &state, label, run_number, (started_at, Instant::now()), RunOutcome::Panicked(payload)) {
            None => {
              guard.cancelled = true;
              return;
            }
            Some(RepeatDisposition::StopFinished) => {
              stop_after_spawn = true;
              true
            }
            Some(RepeatDisposition::Backoff(delay, streak)) => {
              sync_backoff = Some((delay, streak));
              true
            }
            Some(RepeatDisposition::Continue) => true,
          },
        };
        if !spawned {
          guard.cancelled = true;
          return;
        }
        let now = Instant::now();
        let now_ms = sched.clock.now_ms_at(now);
        if should_stop_repeat(&state, shard, Some(now_ms), true) || stop_after_spawn {
          break;
        }
        if let Some((delay, streak)) = sync_backoff {
          apply_allow_all_backoff(&sched, &state, delay, streak);
          continue;
        }
        if !is_manual_trigger && !state.is_paused() && !state.is_cancelled() && !state.has_flag(FLAG_STOPPED) && ctrl.epoch.load(Ordering::Acquire) == local_epoch {
          if matches!(&spec, RepeatSpec::Cron(cs) if cs.next_target_ms == NONE_TS) {
            let mut inner = lock(&shard.inner);
            let Some((_, job)) = inner.get_mut_by_id(state.id) else { return };
            if !job.state.is_paused() && !job.state.is_cancelled() && !job.state.has_flag(FLAG_STOPPED) && ctrl.epoch.load(Ordering::Acquire) == local_epoch {
              let next_sched = compute_next_repeat_schedule(&mut spec, &job.state, now, now_ms, false, due_deadline, cron_target_ms);
              let planned = match &mut job.body {
                JobBody::Repeat(rb) => {
                  let p = rb.spec.plan(&job.state, now, now_ms, next_sched);
                  if matches!(rb.spec, RepeatSpec::Cron(_)) {
                    spec = rb.spec.clone();
                  }
                  p
                }
                JobBody::After(_) => None,
              };
              let Some(plan) = planned else { break };
              job.apply_repeat_plan(&plan, &sched.clock, false);
              cur.apply(&plan);
            }
          } else {
            let Some(plan) = cur.plan_next(&mut spec, &state, (now, now_ms), false, (due_deadline, cron_target_ms)) else { break };
            state.set_next_run_ms(plan.target_ms);
            ctrl.set_deadline(&sched.clock, cur.chunk);
          }
        }
        continue;
      }
      let out = match invoked {
        StartInvoke::Cancelled => RunOutcome::Cancelled,
        StartInvoke::Panicked(payload) => RunOutcome::Panicked(payload),
        StartInvoke::Ready(fut) if overlap == OverlapPolicy::CancelOther => {
          let was_cron_backoff = matches!(&spec, RepeatSpec::Cron(cs) if cs.next_target_ms == NONE_TS);
          active_run = Some(ActiveCancelOther { fut: Box::pin(fut), job_ctx, run_number, started_at, timeout_at, due_deadline, cron_target_ms, was_cron_backoff });
          let can_plan = !state.is_paused() && !state.has_flag(FLAG_STOPPED) && !shard.draining.load(Ordering::Acquire) && !state.has_reached_max_runs();
          let sync_next = |ts: Option<i64>| {
            if ctrl.epoch.load(Ordering::Acquire) == local_epoch && !state.is_paused() && !state.is_cancelled() {
              state.set_next_run_ms(ts);
            }
          };
          if can_plan {
            if is_manual_trigger && cur.chunk.is_some() {
              // Preserve existing periodic deadline and next_run_ms for preemption.
            } else if let Some(plan) = cur.plan_next(&mut spec, &state, (started_at, sched.clock.now_ms_at(started_at)), false, (due_deadline, cron_target_ms)) {
              sync_next(plan.target_ms);
            } else {
              cur.clear();
              sync_next(None);
            }
          } else {
            cur.clear();
            sync_next(None);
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
    let Some(disposition) = eval_repeat_disposition(&sched.clock, &ctx, &state, spec.label(), run_number, (started_at, now), outcome) else {
      guard.cancelled = true;
      let _ = state.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
      let _ = guard.clear_running();
      return;
    };
    let finish_now = |st: &JobState, g: &mut RepeatLoopGuard| {
      let _ = st.mark_terminal(FLAG_FINISHED, Some(shard));
      let _ = g.clear_running();
    };
    let now_ms = sched.clock.now_ms_at(now);
    if should_stop_repeat(&state, shard, Some(now_ms), false) || matches!(disposition, RepeatDisposition::StopFinished) {
      return finish_now(&state, &mut guard);
    }
    let recovering_cron_backoff = was_cron_backoff || matches!(&spec, RepeatSpec::Cron(cs) if cs.next_target_ms == NONE_TS);
    if matches!(disposition, RepeatDisposition::Continue) && !recovering_cron_backoff && ctrl.epoch.load(Ordering::Acquire) == local_epoch && !state.is_paused() && !state.is_cancelled() {
      let Some(plan) = cur.plan_next(&mut spec, &state, (now, now_ms), false, (due_deadline, cron_target_ms)) else { return finish_now(&state, &mut guard) };
      state.set_next_run_ms(plan.target_ms);
      ctrl.set_deadline(&sched.clock, cur.chunk);
      if ctrl.epoch.load(Ordering::Acquire) == local_epoch && guard.clear_running() & (FLAG_PAUSED | FLAG_CANCELLED) == 0 && ctrl.epoch.load(Ordering::Acquire) == local_epoch {
        carried_now = Some((now, now_ms));
        continue;
      }
    }
    let mut ev_opt = None;
    let should_exit = {
      let mut inner = lock(&shard.inner);
      let Some((slot, job)) = inner.get_mut_by_id(state.id) else {
        let _ = guard.clear_running();
        return;
      };
      let draining = shard.draining.load(Ordering::Acquire);
      if draining || check_cancelled_or_disposed(&job.state, &job.ctx) {
        if draining {
          job.state.set_removal_reason(TimerRemovalReason::Drained);
        }
        guard.cancelled = !draining;
        ev_opt = inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev);
        let _ = guard.clear_running();
        true
      } else {
        let was_rescheduled = match &job.body {
          JobBody::Repeat(rb) if rb.schedule_epoch != local_schedule_epoch => {
            spec = rb.spec.clone();
            local_schedule_epoch = rb.schedule_epoch;
            true
          }
          _ => false,
        };
        let _ = guard.clear_running();
        if let RepeatDisposition::Backoff(_, _) = disposition {
          if let JobBody::Repeat(rb) = &mut job.body {
            clear_cron_target(&mut rb.spec);
          }
          clear_cron_target(&mut spec);
        }
        if job.state.is_paused() {
          if let RepeatDisposition::Backoff(delay, _) = disposition {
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
          cur.chunk = None;
          cur.rem = Duration::ZERO;
          local_epoch = ctrl.epoch.load(Ordering::Acquire).wrapping_sub(u64::from(job.trigger_pending > 0));
          false
        } else {
          let next_sched = match disposition {
            RepeatDisposition::Backoff(delay, _) => NextSchedule::Delay { delay, logical: now.checked_add(delay) },
            _ => compute_next_repeat_schedule(&mut spec, &job.state, now, now_ms, was_rescheduled, due_deadline, cron_target_ms),
          };
          let planned = match &mut job.body {
            JobBody::Repeat(rb) => {
              let p = rb.spec.plan(&job.state, now, now_ms, next_sched);
              if matches!(rb.spec, RepeatSpec::Cron(_)) {
                spec = rb.spec.clone();
              }
              p
            }
            JobBody::After(_) => None,
          };
          if let Some(plan) = planned {
            job.apply_repeat_plan(&plan, &sched.clock, false);
            cur.apply(&plan);
            local_epoch = ctrl.epoch.load(Ordering::Acquire).wrapping_sub(u64::from(job.trigger_pending > 0));
            false
          } else {
            ev_opt = inner.terminal_evict_slot(slot, shard, FLAG_FINISHED).map(|(ev, _)| ev);
            true
          }
        }
      }
    };
    if let Some(ev) = ev_opt {
      drop_evicted(Some(&sched), [ev]);
    }
    ret_if!(should_exit);
  }
  if overlap == OverlapPolicy::AllowAll && drain_allow_all_in_flight(&sched, &state, &ctx, &ctrl, &mut ctrl_notified, &mut aborted).await {
    guard.cancelled = true;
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
  let mut inline_has_named = false;
  loop {
    let mut notified = pin!(shard.notify.notified());
    notified.as_mut().enable();
    pending_ids.clear();
    if shard.has_pending_evictions() {
      shard.take_pending_evictions(&mut pending_ids);
    }
    if !inline_completed_ids.is_empty() {
      pending_ids.append(&mut inline_completed_ids);
      inline_has_named = false;
    }
    let (next_deadline, sleep_anchor, has_wall_clock) = {
      let mut inner = lock(&shard.inner);
      if !pending_ids.is_empty() {
        inner.evict_ids(&pending_ids, shard, &mut evicted_batch);
      }
      let now = Instant::now();
      let now_ms = if inner.wall_clock_after_jobs > 0 || inner.wall_clock_repeat_jobs > 0 {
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
      let next = if shard.draining.load(Ordering::Acquire) {
        inner.immediate_triggers.clear();
        None
      } else {
        while let Some(job_id) = inner.immediate_triggers.pop_front() {
          if let Some((slot, job)) = inner.get_mut_by_id(job_id)
            && std::mem::take(&mut job.trigger_pending) != 0
          {
            let (d, nr, ev) = prepare_after_dispatch_slot(&mut inner, shard, slot, now, now_ms, true);
            newly_running_batch += usize::from(nr);
            evicted_batch.extend(ev);
            dispatches.extend(d);
          }
        }
        let mut next = None;
        while let Some((top_deadline, top_slot)) = inner.heap.peek() {
          let slot = top_slot as usize;
          if let Some(Slot::Occupied(job)) = inner.slots.get(slot) {
            let flags = job.state.flags.load(Ordering::Acquire);
            if (flags & FLAG_CANCELLED != 0) || (flags & FLAG_FINISHED == 0 && job.state.signal.is_aborted()) || !is_context_live(&job.ctx) {
              note_fiber_disposed(&job.state, &job.ctx);
              evicted_batch.extend(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED).map(|(ev, _)| ev));
            } else if flags & FLAG_PAUSED != 0 {
              let _ = inner.heap_pop();
            } else if top_deadline > now {
              next = Some(top_deadline);
              break;
            } else {
              let _ = inner.heap_pop();
              if flags & FLAG_RUNNING == 0 {
                let (d, nr, ev) = prepare_after_dispatch_slot(&mut inner, shard, slot, now, now_ms, false);
                newly_running_batch += usize::from(nr);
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
      if newly_running_batch > 0 {
        sched.running_count.fetch_add(newly_running_batch, Ordering::AcqRel);
      }
      inner.driver_notified = false;
      (next, now, inner.wall_clock_after_jobs > 0)
    };
    if !evicted_batch.is_empty() {
      drop_evicted(Some(&sched), std::mem::take(&mut evicted_batch));
    }
    if !dispatches.is_empty() {
      let mut started_at = Instant::now();
      for OneshotDispatch { state, ctx, run_number, fire_time_ms, is_manual_trigger, task } in dispatches.drain(..) {
        let mut fut_opt = None;
        let ready_outcome = match start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || match task {
          DispatchedTask::ZeroArg(fut) => (None, None, fut),
          DispatchedTask::WithContext(factory, jctx) => {
            let timeout_at = state.opts().and_then(|o| o.run_timeout).and_then(|d| jctx.deadline().map(|dl| (d, dl)));
            if sched.draining.load(Ordering::Acquire) {
              jctx.cancel();
            }
            let fut = factory(jctx.clone());
            (timeout_at, Some(jctx), fut)
          }
        }) {
          StartInvoke::Cancelled => Some(RunOutcome::Cancelled),
          StartInvoke::Panicked(payload) => Some(RunOutcome::Panicked(payload)),
          StartInvoke::Ready((timeout_at, job_ctx, mut fut)) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.poll_outcome(cx)))).await {
            Poll::Ready(outcome) => {
              fut_opt = Some(fut);
              Some(outcome)
            }
            Poll::Pending => {
              spawn_pending_oneshot(&sched, state, ctx, run_number, (started_at, timeout_at), job_ctx, fut);
              started_at = Instant::now();
              continue;
            }
          },
        };
        if let Some(outcome) = ready_outcome {
          let ended_at = Instant::now();
          let ok = eval_oneshot_outcome(&sched.clock, &ctx, &state, run_number, started_at, ended_at, outcome);
          started_at = ended_at;
          if !state.finish_oneshot(ok, shard, &sched) {
            let has_name = state.name().is_some();
            inline_has_named |= has_name;
            inline_completed_ids.push(state.id);
            if !has_name {
              emit_removed(Some(&sched), &ctx, &state);
            }
          }
          drop(fut_opt);
        }
      }
    }
    if !inline_completed_ids.is_empty() && (next_deadline.is_none() || inline_has_named || inline_completed_ids.len() >= PENDING_EVICT_WAKE_THRESHOLD) {
      continue;
    }
    match next_deadline {
      Some(deadline) => {
        sleep.as_mut().reset(cap_wall_clock_deadline(sleep_anchor, deadline, has_wall_clock));
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
      }
      None => {
        if shard.has_pending_evictions() || !inline_completed_ids.is_empty() {
          continue;
        }
        let exited = {
          let mut inner = lock(&shard.inner);
          if !inner.needs_driver() && !shard.has_pending_evictions() {
            DriverDropGuard::release_locked(&sched, shard, &mut inner, guard.driver_gen);
            guard.disarmed = true;
            true
          } else {
            inner.driver_notified = false;
            false
          }
        };
        if exited {
          if shard.has_pending_evictions.load(Ordering::SeqCst) {
            pending_ids.clear();
            shard.take_pending_evictions(&mut pending_ids);
            if !pending_ids.is_empty() {
              lock(&shard.inner).evict_ids(&pending_ids, shard, &mut evicted_batch);
              drop_evicted(Some(&sched), std::mem::take(&mut evicted_batch));
            }
          }
          sched.prune_if_idle();
          return;
        }
      }
    }
  }
}

#[inline]
fn collect_active_list_into(out: &mut Vec<TimerHandle>, slots: &[Slot], mut cur: u32, list: usize, single_fiber: bool) {
  if single_fiber {
    let Some(Slot::Occupied(first)) = slots.get(cur as usize) else { return };
    if first.state.signal.is_aborted() {
      return;
    }
    while cur != NONE_SLOT {
      let Some(Slot::Occupied(j)) = slots.get(cur as usize) else { break };
      if !j.state.has_flag(FLAG_CANCELLED | FLAG_FINISHED) {
        out.push(TimerHandle(Some(Arc::clone(&j.state))));
      }
      cur = j.links[list].1;
    }
    return;
  }
  while cur != NONE_SLOT {
    let Some(Slot::Occupied(j)) = slots.get(cur as usize) else { break };
    if j.state.is_active() {
      out.push(TimerHandle(Some(Arc::clone(&j.state))));
    }
    cur = j.links[list].1;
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
      delay,
      mode,
      disposed: AtomicBool::new(!live),
      callback,
      state: Mutex::new(ScheduledState { disposed: !live, pending_arg: None, pending_timer: None, timer_gen: 0, last_run: None, abort_sub: None }),
    });
    if live {
      let weak = Arc::downgrade(&inner);
      let sub = signal.on_abort_scoped(move || {
        if let Some(inner) = weak.upgrade() {
          inner.dispose_inner();
        }
      });
      {
        let mut st = lock(&inner.state);
        if !st.disposed {
          st.abort_sub = Some(sub);
        }
      }
      if signal.is_aborted() || !is_context_live(ctx) {
        inner.dispose_inner();
      }
    }
    inner
  }
  #[inline]
  fn is_disposed(&self) -> bool {
    self.disposed.load(Ordering::Acquire) || self.ctx.fiber().signal().is_aborted() || !is_context_live(&self.ctx)
  }
  fn dispose_inner(&self) {
    self.disposed.store(true, Ordering::Release);
    let (old_timer, old_arg, old_sub) = {
      let mut st = lock(&self.state);
      st.disposed = true;
      st.timer_gen = st.timer_gen.wrapping_add(1);
      (st.pending_timer.take(), st.pending_arg.take(), st.abort_sub.take())
    };
    if let Some(h) = old_timer {
      h.cancel();
    }
    drop(old_arg);
    drop(old_sub);
  }
  fn schedule_timer(self: &Arc<Self>, st: &mut ScheduledState<T>, delay: Duration) {
    st.timer_gen = st.timer_gen.wrapping_add(1);
    let timer_gen = st.timer_gen;
    let inner = Arc::clone(self);
    let handle = TimerService.after_in(&self.ctx, delay, async move {
      let arg = {
        let mut st = lock(&inner.state);
        if st.disposed || st.timer_gen != timer_gen {
          None
        } else {
          st.pending_timer = None;
          if matches!(inner.mode, ScheduleMode::Throttle { .. }) {
            st.last_run = Some(Instant::now());
          }
          st.pending_arg.take()
        }
      };
      if let Some(arg) = arg {
        (inner.callback)(arg);
      }
    });
    if handle.is_active() {
      st.pending_timer = Some(handle);
    } else {
      st.pending_timer = None;
    }
  }
  fn call(self: &Arc<Self>, arg: T) {
    ret_if!(self.disposed.load(Ordering::Acquire));
    if self.ctx.fiber().signal().is_aborted() || !is_context_live(&self.ctx) {
      self.dispose_inner();
      return;
    }
    let (run_now, old_timer, old_arg) = {
      let mut st = lock(&self.state);
      if st.disposed || self.ctx.fiber().signal().is_aborted() || !is_context_live(&self.ctx) {
        st.disposed = true;
        self.disposed.store(true, Ordering::Release);
        st.timer_gen = st.timer_gen.wrapping_add(1);
        (None, st.pending_timer.take(), st.pending_arg.take())
      } else {
        match self.mode {
          ScheduleMode::Debounce => {
            let prev_arg = st.pending_arg.replace(arg);
            let reused = st.pending_timer.as_ref().is_some_and(|h| h.reschedule(TimerSchedule::After(self.delay)).is_ok());
            if !reused {
              st.pending_timer = None;
              self.schedule_timer(&mut st, self.delay);
            }
            (None, None, prev_arg)
          }
          ScheduleMode::Throttle { trailing } => {
            let now = Instant::now();
            let remaining = st.last_run.map_or(Duration::ZERO, |last| self.delay.saturating_sub(now.saturating_duration_since(last)));
            if remaining.is_zero() {
              st.last_run = Some(now);
              st.timer_gen = st.timer_gen.wrapping_add(1);
              (Some(arg), st.pending_timer.take(), st.pending_arg.take())
            } else if trailing {
              let prev_arg = st.pending_arg.replace(arg);
              if !st.pending_timer.as_ref().is_some_and(TimerHandle::is_active) {
                st.pending_timer = None;
                self.schedule_timer(&mut st, remaining);
              }
              (None, None, prev_arg)
            } else {
              (None, None, Some(arg))
            }
          }
        }
      }
    };
    if let Some(h) = old_timer {
      h.cancel();
    }
    drop(old_arg);
    if let Some(arg) = run_now {
      (self.callback)(arg);
    }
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
    self.inner.is_disposed()
  }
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
  pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Every { period: period.max(MIN_INTERVAL) }, None, ZeroArgTask(task)).unwrap_or(TimerHandle(None))
  }
  /// Schedules a repeating interval timer job that receives a [`JobContext`] on each execution.
  pub fn every_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Every { period: period.max(MIN_INTERVAL) }, None, CtxTask(task)).unwrap_or(TimerHandle(None))
  }
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new(CronJobState { schedule, next_target_ms: NONE_TS })), None, ZeroArgTask(task)).unwrap_or(TimerHandle(None))
  }
  /// Schedules a repeating cron timer job that receives a [`JobContext`] on each execution.
  pub fn cron_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new(CronJobState { schedule, next_target_ms: NONE_TS })), None, CtxTask(task)).unwrap_or(TimerHandle(None))
  }
  fn schedule_inner<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: T, wrap_after: impl FnOnce(T) -> AfterTask,
  ) -> Result<TimerHandle, ScheduleError> {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_after_job(ctx, wrap_after(task), delay, extra),
      TimerSchedule::Every(period) => schedule_repeat_job(ctx, RepeatSpec::Every { period: period.max(MIN_INTERVAL) }, extra, task),
      TimerSchedule::Cron(cron) => {
        let cron = apply_cron_options(cron, extra.as_deref())?;
        schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS })), extra, task)
      }
    }
  }
  pub fn schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, ZeroArgTask(task), |mut t| AfterTask::ZeroArg(TaskFuture::Infallible(Box::pin(async move { (t.0)().await }))))
  }
  /// Schedules an infallible timer job with options that receives a [`JobContext`] on each execution.
  pub fn schedule_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, CtxTask(task), |mut t| AfterTask::WithContext(Box::new(move |jctx| TaskFuture::Infallible(Box::pin(async move { (t.0)(jctx).await })))))
  }
  pub fn try_schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = Result<(), E>> + Send + 'static, E: Into<CoreError> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, ZeroArgTask(task), |mut t| AfterTask::ZeroArg(TaskFuture::Fallible(Box::pin(async move { (t.0)().await.map_err(Into::into) }))))
  }
  /// Schedules a fallible timer job with options that receives a [`JobContext`] on each execution.
  pub fn try_schedule_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = Result<(), E>> + Send + 'static, E: Into<CoreError> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, CtxTask(task), |mut t| {
      AfterTask::WithContext(Box::new(move |jctx| TaskFuture::Fallible(Box::pin(async move { (t.0)(jctx).await.map_err(Into::into) }))))
    })
  }
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    (id != 0).then(current_scheduler).flatten().and_then(|s| s.job_by_id(id))
  }
  pub fn job_by_name(&self, name: &str) -> Option<TimerHandle> {
    current_scheduler().and_then(|s| lock(&s.by_name).get(name).copied().and_then(|id| s.job_by_id(id)))
  }
  /// Returns `true` if an active timer job with the given name exists on the current Tokio runtime.
  pub fn has_job(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| lock(&s.by_name).get(name).copied().is_some_and(|id| s.has_active_id(id)))
  }
  /// Cancels the active timer job registered under `name`, returning `true` if a job was found and cancelled.
  pub fn cancel_by_name(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.cancel_by_name(name))
  }
  pub fn reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    current_scheduler().map_or(Ok(false), |s| s.reschedule_by_name(name, schedule))
  }
  pub fn pause_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.pause_group(group))
  }
  pub fn resume_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.resume_group(group))
  }
  pub fn cancel_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.cancel_group(group))
  }
  pub fn active_count(&self) -> usize {
    current_scheduler().map_or(0, |s| s.total_active_count())
  }
  pub fn jobs(&self) -> Vec<TimerHandle> {
    let Some(s) = current_scheduler() else { return Vec::new() };
    let mut out = Vec::with_capacity(s.total_active_count());
    let mut shards_matched = 0usize;
    s.for_each_used_shard(|_, shard| {
      if shard.live_slots.load(Ordering::Acquire) == 0 && !shard.has_pending_evictions() {
        return;
      }
      let before = out.len();
      s.run_drained_shard(shard, |_, inner| {
        collect_active_list_into(&mut out, &inner.slots, inner.active_head, LIST_ACTIVE, false);
        ((), (), None, false)
      });
      shards_matched += usize::from(out.len() > before);
    });
    finalize_job_list(out, shards_matched)
  }
  fn collect_indexed_jobs(sched: &Scheduler, mask: u32, groups_only: bool, list: usize, single_fiber: bool, mut pick: impl FnMut(&ShardInner) -> Option<(u32, usize)>) -> Vec<TimerHandle> {
    if mask == 0 {
      return Vec::new();
    }
    let mut out = Vec::new();
    let mut shards_matched = 0usize;
    sched.for_each_shard_in_mask(mask, |_, shard| {
      let empty = if groups_only { shard.group_count.load(Ordering::Acquire) == 0 } else { shard.live_slots.load(Ordering::Acquire) == 0 };
      if empty {
        return;
      }
      let inner = lock(&shard.inner);
      if let Some((head, len)) = pick(&inner) {
        let before = out.len();
        out.reserve(len);
        collect_active_list_into(&mut out, &inner.slots, head, list, single_fiber);
        shards_matched += usize::from(out.len() > before);
      }
    });
    finalize_job_list(out, shards_matched)
  }
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else { return Vec::new() };
    let used = sched.used_shards.load(Ordering::Acquire);
    if used == 0 {
      return Vec::new();
    }
    let fk = fiber_key_of(ctx.fiber(), ctx);
    let mask = if used.is_power_of_two() { used } else { lock(&sched.fiber_meta).get(&fk).map_or(0, |m| m.shard_mask.load(Ordering::Acquire)) & used };
    Self::collect_indexed_jobs(&sched, mask, false, LIST_FIBER, true, |inner| inner.fibers.get(&fk).map(|e| (e.head, e.len)))
  }
  pub fn jobs_in_group(&self, group: &str) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else { return Vec::new() };
    Self::collect_indexed_jobs(&sched, sched.used_shards.load(Ordering::Acquire), true, LIST_GROUP, false, |inner| inner.groups.get(group).map(|e| (e.head, e.len)))
  }
  pub async fn wait_idle(&self, timeout: Option<Duration>) -> bool {
    if let Some(sched) = current_scheduler() { sched.wait_idle_inner(timeout).await } else { true }
  }
  pub async fn drain(&self, timeout: Option<Duration>) -> DrainOutcome {
    if let Some(sched) = current_scheduler() { sched.drain_inner(timeout).await } else { DrainOutcome::Idle }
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
    sched.for_each_group_shard(|_, shard| names.extend(lock(&shard.inner).groups.keys().cloned()));
    names.len()
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
