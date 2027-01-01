use super::handle::{FLAG_CANCELLED, FLAG_REMOVAL_EMITTED, JobState};
use super::scheduler::{Scheduler, Shard};
#[cfg(doc)]
use super::{TimerHandle, TimerService};
use crate::{CronSchedule, CustomTrigger, ExclusionCalendar};
#[cfg(feature = "cron-tz")]
use crate::{CronTimeZone, DstPolicy};
use cordis_core::Context;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::{fmt, time::Duration};

/// Default fail-closed maximum concurrent in-flight runs for [`OverlapPolicy::AllowAll`] jobs.
pub const DEFAULT_MAX_CONCURRENT_RUNS: usize = 64;
/// Default fail-closed maximum queued manual triggers for [`OverlapPolicy::AllowAll`] and [`OverlapPolicy::BufferAll`] jobs.
pub const DEFAULT_MAX_PENDING_TRIGGERS: u32 = 64;
/// Default fail-closed maximum queued overlapping ticks for [`OverlapPolicy::BufferAll`] jobs.
pub const DEFAULT_MAX_BUFFERED_RUNS: usize = 64;
/// Default fail-closed maximum number of occurrences replayed by a single [`TimerHandle::backfill`] request.
pub const DEFAULT_BACKFILL_MAX_RUNS: usize = 1_000;
/// Default misfire grace window (`0 ms`, meaning any overrun triggers [`MisfirePolicy`]).
pub const DEFAULT_MISFIRE_THRESHOLD: Duration = Duration::ZERO;
/// Default job dispatch priority (`0`, where lower numeric values dispatch first).
pub const DEFAULT_PRIORITY: i32 = 0;

/// Request parameters for deterministic historical schedule backfill via [`TimerHandle::backfill`] or [`TimerService::backfill_by_name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackfillRequest {
  /// Inclusive start of the historical replay window in UTC epoch milliseconds.
  pub start_at_ms: i64,
  /// Inclusive end of the historical replay window in UTC epoch milliseconds.
  pub end_at_ms: i64,
  /// Optional override for the job's configured [`OverlapPolicy`] during backfill.
  pub overlap: Option<OverlapPolicy>,
  /// Maximum number of missed occurrences to enqueue in this backfill request (defaults to [`DEFAULT_BACKFILL_MAX_RUNS`]).
  pub max_runs: usize,
}
impl BackfillRequest {
  /// Creates a backfill request covering `[start_at_ms, end_at_ms]` with default overlap and replay limits.
  pub const fn new(start_at_ms: i64, end_at_ms: i64) -> Self {
    Self { start_at_ms, end_at_ms, overlap: None, max_runs: DEFAULT_BACKFILL_MAX_RUNS }
  }
  /// Overrides the job's [`OverlapPolicy`] for this backfill request.
  pub const fn with_overlap(mut self, overlap: OverlapPolicy) -> Self {
    self.overlap = Some(overlap);
    self
  }
  /// Sets the maximum number of occurrences to enqueue for this backfill request.
  pub const fn with_max_runs(mut self, max_runs: usize) -> Self {
    self.max_runs = max_runs;
    self
  }
}
/// Summary returned by [`TimerHandle::backfill`] and [`TimerService::backfill_by_name`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BackfillOutcome {
  /// Scheduled UTC epoch millisecond timestamps enqueued for replay, in chronological order.
  pub scheduled_times_ms: Vec<i64>,
  /// Number of candidate occurrences skipped due to [`OverlapPolicy`].
  pub skipped: usize,
  /// `true` if the window contained additional occurrences beyond `max_runs` or the job's remaining `max_runs` budget.
  pub truncated: bool,
}
impl BackfillOutcome {
  /// Returns the number of occurrences enqueued for replay.
  #[inline]
  pub fn enqueued(&self) -> usize {
    self.scheduled_times_ms.len()
  }
}

/// Kind of scheduled timer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TimerKind {
  After = 0,
  Every = 1,
  Cron = 2,
  At = 3,
  FixedDelay = 4,
  Custom = 5,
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
  PauseOnError,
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
  BufferAll,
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
  /// Optional grace window within which a delayed tick fires immediately instead of triggering [`MisfirePolicy`] (defaults to [`DEFAULT_MISFIRE_THRESHOLD`]).
  pub misfire_threshold: Option<Duration>,
  /// Optional dispatch priority for simultaneous expirations sharing a deadline; lower numeric values dispatch first (defaults to [`DEFAULT_PRIORITY`]).
  pub priority: Option<i32>,
  pub run_timeout: Option<Duration>,
  pub jitter: Option<Duration>,
  /// Optional delay before the first firing of a repeating `Every` or `FixedDelay` timer (e.g. `Duration::ZERO` to fire immediately).
  pub initial_delay: Option<Duration>,
  #[cfg(feature = "cron-tz")]
  pub timezone: Option<CronTimeZone>,
  #[cfg(feature = "cron-tz")]
  pub dst_policy: Option<DstPolicy>,
  pub failure_policy: Option<FailurePolicy>,
  pub max_consecutive_failures: Option<u64>,
  pub pause_after_consecutive_failures: Option<u64>,
  pub overlap: Option<OverlapPolicy>,
  /// Optional cooperative cancellation grace period before an in-flight context-aware run is dropped.
  pub cancel_grace_period: Option<Duration>,
  /// Maximum concurrent in-flight runs permitted for [`OverlapPolicy::AllowAll`] jobs (defaults to [`DEFAULT_MAX_CONCURRENT_RUNS`]).
  pub max_concurrent_runs: Option<usize>,
  /// Maximum queued manual triggers permitted for [`OverlapPolicy::AllowAll`] and [`OverlapPolicy::BufferAll`] jobs (defaults to [`DEFAULT_MAX_PENDING_TRIGGERS`]).
  pub max_pending_triggers: Option<u32>,
  /// Maximum queued overlapping scheduled ticks permitted for [`OverlapPolicy::BufferAll`] jobs (defaults to [`DEFAULT_MAX_BUFFERED_RUNS`]).
  pub max_buffered_runs: Option<usize>,
  /// Optional immutable exclusion calendar defining blocked weekdays, holidays, daily blackout windows, maintenance ranges, or cron rules.
  pub exclusion_calendar: Option<Arc<ExclusionCalendar>>,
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
    with_misfire_threshold => misfire_threshold: Duration,
    with_priority => priority: i32,
    with_run_timeout => run_timeout: Duration,
    with_jitter => jitter: Duration,
    with_initial_delay => initial_delay: Duration,
    with_failure_policy => failure_policy: FailurePolicy,
    with_max_consecutive_failures => max_consecutive_failures: u64,
    with_pause_after_consecutive_failures => pause_after_consecutive_failures: u64,
    with_overlap => overlap: OverlapPolicy,
    with_cancel_grace_period => cancel_grace_period: Duration,
    with_max_concurrent_runs => max_concurrent_runs: usize,
    with_max_pending_triggers => max_pending_triggers: u32,
    with_max_buffered_runs => max_buffered_runs: usize,
    with_exclusion_calendar => exclusion_calendar: Arc<ExclusionCalendar>,
    #[cfg(feature = "cron-tz")]
    with_timezone => timezone: CronTimeZone,
    #[cfg(feature = "cron-tz")]
    with_dst_policy => dst_policy: DstPolicy,
  );
}
/// Partial live update applied in place to an active scheduled job's options.
///
/// Unset fields (`None`) preserve the job's current setting; `Some(Some(v))` sets or
/// replaces the option; `Some(None)` clears an optional setting back to its default.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JobOptionsUpdate {
  pub exclusion_calendar: Option<Option<Arc<ExclusionCalendar>>>,
  pub jitter: Option<Option<Duration>>,
  pub overlap: Option<OverlapPolicy>,
  pub end_at_ms: Option<Option<i64>>,
  pub max_consecutive_failures: Option<Option<u64>>,
  pub pause_after_consecutive_failures: Option<Option<u64>>,
  pub failure_policy: Option<FailurePolicy>,
  pub max_runs: Option<Option<u64>>,
  pub misfire: Option<Option<MisfirePolicy>>,
  pub misfire_threshold: Option<Option<Duration>>,
  pub priority: Option<Option<i32>>,
  pub run_timeout: Option<Option<Duration>>,
  pub cancel_grace_period: Option<Option<Duration>>,
  pub max_concurrent_runs: Option<Option<usize>>,
  pub max_pending_triggers: Option<Option<u32>>,
  pub max_buffered_runs: Option<Option<usize>>,
}
impl JobOptionsUpdate {
  pub fn new() -> Self {
    Self::default()
  }
  job_option_setters!(
    with_exclusion_calendar => exclusion_calendar: Option<Arc<ExclusionCalendar>>,
    with_jitter => jitter: Option<Duration>,
    with_overlap => overlap: OverlapPolicy,
    with_end_at_ms => end_at_ms: Option<i64>,
    with_max_consecutive_failures => max_consecutive_failures: Option<u64>,
    with_pause_after_consecutive_failures => pause_after_consecutive_failures: Option<u64>,
    with_failure_policy => failure_policy: FailurePolicy,
    with_max_runs => max_runs: Option<u64>,
    with_misfire => misfire: Option<MisfirePolicy>,
    with_misfire_threshold => misfire_threshold: Option<Duration>,
    with_priority => priority: Option<i32>,
    with_run_timeout => run_timeout: Option<Duration>,
    with_cancel_grace_period => cancel_grace_period: Option<Duration>,
    with_max_concurrent_runs => max_concurrent_runs: Option<usize>,
    with_max_pending_triggers => max_pending_triggers: Option<u32>,
    with_max_buffered_runs => max_buffered_runs: Option<usize>,
  );
  pub(super) fn apply_to(&self, opts: &mut JobOptions) {
    if let Some(cal) = &self.exclusion_calendar {
      opts.exclusion_calendar = cal.clone();
    }
    if let Some(jitter) = self.jitter {
      opts.jitter = jitter;
    }
    if let Some(overlap) = self.overlap {
      opts.overlap = Some(overlap);
    }
    if let Some(end_at_ms) = self.end_at_ms {
      opts.end_at_ms = end_at_ms;
    }
    if let Some(max) = self.max_consecutive_failures {
      opts.max_consecutive_failures = max;
    }
    if let Some(max) = self.pause_after_consecutive_failures {
      opts.pause_after_consecutive_failures = max;
    }
    if let Some(policy) = self.failure_policy {
      opts.failure_policy = Some(policy);
    }
    if let Some(max_runs) = self.max_runs {
      opts.max_runs = max_runs;
    }
    if let Some(misfire) = self.misfire {
      opts.misfire = misfire;
    }
    if let Some(threshold) = self.misfire_threshold {
      opts.misfire_threshold = threshold;
    }
    if let Some(priority) = self.priority {
      opts.priority = priority;
    }
    if let Some(timeout) = self.run_timeout {
      opts.run_timeout = timeout;
    }
    if let Some(grace) = self.cancel_grace_period {
      opts.cancel_grace_period = grace;
    }
    if let Some(max) = self.max_concurrent_runs {
      opts.max_concurrent_runs = max;
    }
    if let Some(max) = self.max_pending_triggers {
      opts.max_pending_triggers = max;
    }
    if let Some(max) = self.max_buffered_runs {
      opts.max_buffered_runs = max;
    }
  }
}
/// Schedule specification for [`TimerService::schedule_in`], [`TimerHandle::reschedule`], and [`TimerService::reschedule_by_name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerSchedule {
  After(Duration),
  Every(Duration),
  Cron(CronSchedule),
  At(i64),
  FixedDelay(Duration),
  Custom(CustomTrigger),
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
  InvalidOverlapPolicy,
  InvalidConcurrencyLimit,
  InvalidCalendar,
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
      Self::InvalidOverlapPolicy => "invalid timer overlap policy: fixed-delay jobs require serial execution (Skip, BufferOne, or BufferAll)",
      Self::InvalidConcurrencyLimit => "invalid timer concurrency, buffer, or pending trigger limit: value must be greater than zero",
      Self::InvalidCalendar => "invalid timer exclusion calendar configuration",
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
        pub(super) fn new(s: &JobState, timestamp_ms: i64, $($field: $ty),*) -> Self {
          Self { job_id: s.id, name: s.name_arc(), group: s.group_arc(), kind: s.kind(), timestamp_ms, $($field),* }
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
  /// Payload emitted by [`TimerMisfiredEvent`] when an overdue scheduled tick is handled by [`MisfirePolicy`].
  TimerMisfiredPayload { scheduled_fire_time_ms: i64, policy: MisfirePolicy, overdue: Duration },
  /// Payload passed to synchronous [`TimerVetoEvent`] listeners before a scheduled timer run executes.
  TimerVetoPayload { scheduled_fire_time_ms: i64, is_manual_trigger: bool, runs: u64 },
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
cordis_core::event_key!(
  /// Event emitted when a scheduled timer tick misses its fire time past `misfire_threshold`.
  pub TimerMisfiredEvent => "timer/misfired", TimerMisfiredPayload
);
cordis_core::event_key!(
  /// Synchronous bail hook checked before executing a timer job; returning `Ok(Some(reason))` skips the run.
  pub TimerVetoEvent => "timer/veto", cordis_core::SyncMode, TimerVetoPayload, Option<String>
);

#[derive(Clone, Copy)]
pub(super) struct MisfireInfo {
  pub(super) scheduled_fire_time_ms: i64,
  pub(super) policy: MisfirePolicy,
  pub(super) overdue: Duration,
}

pub(super) struct MisfireNotice {
  pub(super) ctx: Context,
  pub(super) state: Arc<JobState>,
  pub(super) timestamp_ms: i64,
  pub(super) info: MisfireInfo,
}

pub(super) fn emit_misfired(notice: Option<MisfireNotice>) {
  if let Some(n) = notice {
    let _ = n.ctx.emit_with::<TimerMisfiredEvent>(|| TimerMisfiredPayload::new(&n.state, n.timestamp_ms, n.info.scheduled_fire_time_ms, n.info.policy, n.info.overdue));
  }
}
pub(super) fn emit_removed(sched_opt: Option<&Scheduler>, shard_opt: Option<&Shard>, ctx: &Context, state: &JobState) {
  ret_if!(state.flags.load(Ordering::Relaxed) & FLAG_REMOVAL_EMITTED != 0 || state.flags.fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel) & FLAG_REMOVAL_EMITTED != 0);
  const REASONS: [TimerRemovalReason; 6] =
    [TimerRemovalReason::Completed, TimerRemovalReason::Cancelled, TimerRemovalReason::FiberDisposed, TimerRemovalReason::MaxRuns, TimerRemovalReason::FailureStopped, TimerRemovalReason::Drained];
  let r = state.removal_reason.load(Ordering::Acquire);
  let reason = if (1..=6).contains(&r) {
    REASONS[(r - 1) as usize]
  } else {
    match () {
      _ if state.signal.is_aborted() => TimerRemovalReason::FiberDisposed,
      _ if state.has_flag(FLAG_CANCELLED) => TimerRemovalReason::Cancelled,
      _ if state.has_reached_max_runs() => TimerRemovalReason::MaxRuns,
      _ => TimerRemovalReason::Completed,
    }
  };
  let _ = ctx.emit_with::<TimerRemovedEvent>(|| {
    let ts =
      sched_opt.map(|s| s.clock.now_ms_at(s.now_on_runtime())).or_else(|| shard_opt.and_then(|sh| sh.now_and_ms_on_runtime().map(|(_, ms)| ms))).unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
    TimerRemovedPayload::new(state, ts, state.runs(), reason)
  });
}
