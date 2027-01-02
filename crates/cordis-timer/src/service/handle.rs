use super::scheduler::{FiberKey, JobBody, Scheduler, Shard};
use super::types::{
  BackfillOutcome, BackfillRequest, DEFAULT_MAX_BUFFERED_RUNS, DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DEFAULT_MISFIRE_THRESHOLD, DEFAULT_PRIORITY, FailurePolicy, JobOptions,
  JobOptionsUpdate, MisfirePolicy, OverlapPolicy, RetryPolicy, ScheduleError, TimerKind, TimerRemovalReason, TimerSchedule,
};
use crate::ExclusionCalendar;
#[cfg(feature = "cron-tz")]
use crate::{CronTimeZone, DstPolicy};
use cordis_core::AbortSignal;
use cordis_core::lock::lock;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::Duration;
use tokio::{sync::Notify, time::Instant};

pub(super) const FLAG_CANCELLED: u8 = 1;
pub(super) const FLAG_FINISHED: u8 = 2;
pub(super) const FLAG_PAUSED: u8 = 4;
pub(super) const FLAG_RUNNING: u8 = 8;
pub(super) const FLAG_COUNTED: u8 = 16;
pub(super) const FLAG_EVICTED: u8 = 32;
pub(super) const FLAG_STOPPED: u8 = 64;
pub(super) const FLAG_REMOVAL_EMITTED: u8 = 128;
pub(super) const NONE_TS: i64 = i64::MIN;

#[inline]
pub(super) fn load_ts(atom: &AtomicI64) -> Option<i64> {
  Some(atom.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS)
}
#[inline]
pub(super) fn signal_once(flag: &AtomicBool, notify: &Notify) {
  (!flag.swap(true, Ordering::AcqRel)).then(|| notify.notify_waiters());
}
pub(super) async fn wait_until(notify: &Notify, mut cond: impl FnMut() -> bool) {
  while !cond() {
    let mut notified = pin!(notify.notified());
    notified.as_mut().enable();
    ret_if!(cond());
    notified.await;
  }
}

#[derive(Debug)]
struct JobContextInner {
  job_id: u64,
  name: Option<Arc<str>>,
  group: Option<Arc<str>>,
  run_number: u64,
  attempt: u32,
  scheduled_fire_time_ms: i64,
  fire_time_ms: i64,
  previous_fire_time_ms: Option<i64>,
  next_fire_time_ms: Option<i64>,
  consecutive_failures: u64,
  is_manual_trigger: bool,
  is_backfill: bool,
  deadline: Option<Instant>,
  cancelled: AtomicBool,
  cancel_notify: Notify,
}

/// Execution context passed to context-aware scheduled timer jobs.
#[derive(Debug, Clone)]
pub struct JobContext(Arc<JobContextInner>);

macro_rules! field_getters {
  ($($(#[$meta:meta])* $vis:vis $fn_name:ident -> $ty:ty : |$s:ident| $body:expr),* $(,)?) => {
    $($(#[$meta])* #[inline] $vis fn $fn_name(&self) -> $ty { let $s = self; $body })*
  };
}

impl JobContext {
  pub(super) fn new(s: &JobState, run_number: u64, attempt: u32, fire_times: super::scheduler::RepeatFireTimes, manual: bool, backfill: bool, deadline: Option<Instant>) -> Self {
    Self(Arc::new(JobContextInner {
      job_id: s.id,
      name: s.name_arc(),
      group: s.group_arc(),
      run_number,
      attempt,
      scheduled_fire_time_ms: fire_times.scheduled_ms,
      fire_time_ms: fire_times.fire_ms,
      previous_fire_time_ms: fire_times.prev_ms,
      next_fire_time_ms: fire_times.next_ms,
      consecutive_failures: s.consecutive_failures.load(Ordering::Acquire),
      is_manual_trigger: manual,
      is_backfill: backfill,
      deadline,
      cancelled: AtomicBool::new(false),
      cancel_notify: Notify::new(),
    }))
  }
  pub(super) fn cancel(&self) {
    signal_once(&self.0.cancelled, &self.0.cancel_notify);
  }
  field_getters!(
    pub job_id -> u64: |s| s.0.job_id,
    pub run_number -> u64: |s| s.0.run_number,
    /// 1-based attempt number for this occurrence (`1` for the initial attempt, `2+` for retries).
    pub attempt -> u32: |s| s.0.attempt,
    /// Returns `true` if this execution is a retry attempt (`attempt() > 1`).
    pub is_retry -> bool: |s| s.0.attempt > 1,
    pub scheduled_fire_time_ms -> i64: |s| s.0.scheduled_fire_time_ms,
    pub fire_time_ms -> i64: |s| s.0.fire_time_ms,
    pub previous_fire_time_ms -> Option<i64>: |s| s.0.previous_fire_time_ms,
    pub next_fire_time_ms -> Option<i64>: |s| s.0.next_fire_time_ms,
    pub consecutive_failures -> u64: |s| s.0.consecutive_failures,
    pub is_manual_trigger -> bool: |s| s.0.is_manual_trigger,
    pub is_backfill -> bool: |s| s.0.is_backfill,
    pub deadline -> Option<Instant>: |s| s.0.deadline,
    pub name -> Option<&str>: |s| s.0.name.as_deref(),
    pub group -> Option<&str>: |s| s.0.group.as_deref(),
    pub is_cancelled -> bool: |s| s.0.cancelled.load(Ordering::Acquire),
  );
  pub async fn cancelled(&self) {
    wait_until(&self.0.cancel_notify, || self.is_cancelled()).await;
  }
}

pub(super) struct VirtualClock {
  pub(super) origin_tokio: Instant,
  pub(super) origin_std: std::time::Instant,
  pub(super) origin_epoch_ms: i64,
  pub(super) drift_ms: AtomicI64,
  pub(super) last_sync_tokio_ms: AtomicU64,
  skew_secs: AtomicU64,
}

impl VirtualClock {
  pub(super) fn new() -> Self {
    Self {
      origin_tokio: Instant::now(),
      origin_std: std::time::Instant::now(),
      origin_epoch_ms: cordis_core::now_epoch_ms() as i64,
      drift_ms: AtomicI64::new(0),
      last_sync_tokio_ms: AtomicU64::new(0),
      skew_secs: AtomicU64::new(0),
    }
  }
  #[inline]
  pub(super) fn rebase_if_skewed(&self, now: Instant) {
    let new_skew = now.saturating_duration_since(self.origin_tokio).saturating_sub(self.origin_std.elapsed()).as_secs();
    let prev = self.skew_secs.load(Ordering::Relaxed);
    if new_skew >= prev.saturating_add(5) {
      self.skew_secs.fetch_max(new_skew, Ordering::Release);
      self.last_sync_tokio_ms.store(0, Ordering::Relaxed);
    }
  }
  #[inline]
  pub(super) fn now_ms_at(&self, now: Instant) -> i64 {
    self.now_ms_impl(now, false).0
  }
  pub(super) fn now_ms_impl(&self, now: Instant, force: bool) -> (i64, i64) {
    let skew_s = self.skew_secs.load(Ordering::Acquire);
    let d = now.saturating_duration_since(self.origin_tokio).saturating_sub(Duration::from_secs(skew_s));
    let tokio_ms = d.as_secs().saturating_mul(1_000).saturating_add(u64::from(d.subsec_nanos().div_ceil(1_000_000)));
    let prev = self.drift_ms.load(Ordering::Acquire);
    let drift = if force || {
      let last = self.last_sync_tokio_ms.load(Ordering::Relaxed);
      tokio_ms.saturating_sub(last) >= 1_000 && self.last_sync_tokio_ms.compare_exchange(last, tokio_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    } {
      force.then(|| self.last_sync_tokio_ms.store(tokio_ms, Ordering::Relaxed));
      let sys_ms = cordis_core::now_epoch_ms() as i64;
      let measured = sys_ms.saturating_sub(self.origin_epoch_ms).saturating_sub(i64::try_from(self.origin_std.elapsed().as_millis()).unwrap_or(i64::MAX));
      if measured.saturating_sub(prev).abs() >= 50 {
        self.drift_ms.store(measured, Ordering::Release);
        measured
      } else {
        prev
      }
    } else {
      prev
    };
    (self.origin_epoch_ms.saturating_add(i64::try_from(tokio_ms).unwrap_or(i64::MAX)).saturating_add(drift), drift)
  }
}

#[derive(Debug)]
pub(super) struct JobExtra {
  pub(super) name: Option<Arc<str>>,
  pub(super) group: Option<Arc<str>>,
}

pub(super) struct ActiveCancelInner {
  pub(super) preempted: AtomicBool,
  pub(super) finished: AtomicBool,
  pub(super) preempt_notify: Notify,
  pub(super) finish_notify: Notify,
}

#[derive(Clone)]
pub(super) struct ActiveCancelHandle {
  pub(super) run_gen: u64,
  pub(super) inner: Arc<ActiveCancelInner>,
}

impl ActiveCancelHandle {
  pub(super) fn new(run_gen: u64) -> Self {
    Self { run_gen, inner: Arc::new(ActiveCancelInner { preempted: AtomicBool::new(false), finished: AtomicBool::new(false), preempt_notify: Notify::new(), finish_notify: Notify::new() }) }
  }
}

#[inline]
pub(super) fn try_acquire_allow_all(counter: &AtomicUsize, max: usize) -> bool {
  counter.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur < max).then_some(cur + 1)).is_ok()
}
#[inline]
pub(super) fn release_allow_all_counter(counter: &AtomicUsize) -> usize {
  counter.fetch_sub(1, Ordering::SeqCst)
}

#[derive(Debug)]
pub(super) struct JobState {
  pub(super) id: u64,
  pub(super) fiber_key: FiberKey,
  pub(super) extra: Option<Box<JobExtra>>,
  pub(super) options: OnceLock<RwLock<JobOptions>>,
  pub(super) allow_all_active: AtomicUsize,
  pub(super) kind: AtomicU8,
  pub(super) flags: AtomicU8,
  pub(super) removal_reason: AtomicU8,
  pub(super) has_pending_work: AtomicBool,
  pub(super) next_run_ms: AtomicI64,
  pub(super) previous_run_ms: AtomicI64,
  pub(super) last_scheduled_ms: AtomicI64,
  pub(super) last_completion_ms: AtomicI64,
  pub(super) last_error_at_ms: AtomicI64,
  pub(super) last_run_duration_ms: AtomicI64,
  pub(super) runs: AtomicU64,
  pub(super) error_count: AtomicU64,
  pub(super) consecutive_failures: AtomicU64,
  pub(super) interrupt_gen: AtomicU64,
  pub(super) cancel_notify: OnceLock<Box<Notify>>,
  pub(super) signal: AbortSignal,
  pub(super) shard: Weak<Shard>,
}

impl JobState {
  #[inline]
  pub(super) fn with_opts<R>(&self, f: impl FnOnce(&JobOptions) -> R) -> Option<R> {
    self.options.get().map(|rw| f(&rw.read().unwrap_or_else(std::sync::PoisonError::into_inner)))
  }
  #[inline]
  pub(super) fn opts_cloned(&self) -> Option<JobOptions> {
    self.with_opts(Clone::clone)
  }
  pub(super) fn write_opts(&self, opts: JobOptions) {
    if let Some(rw) = self.options.get() {
      *rw.write().unwrap_or_else(std::sync::PoisonError::into_inner) = opts;
    } else {
      let _ = self.options.set(RwLock::new(opts));
    }
  }
  #[inline]
  pub(super) fn allow_all_active(&self) -> &AtomicUsize {
    &self.allow_all_active
  }
  #[inline]
  pub(super) fn is_running(&self) -> bool {
    self.has_flag(FLAG_RUNNING) || self.allow_all_active.load(Ordering::Acquire) > 0
  }
  pub(super) fn wake_cancel_waiters(&self, prev: u8) {
    if prev & FLAG_RUNNING != 0 || self.allow_all_active.load(Ordering::Acquire) > 0 {
      fence(Ordering::SeqCst);
      self.cancel_notify.get().inspect(|n| n.notify_waiters());
    }
  }
  #[inline]
  pub(super) fn interrupt_gen(&self) -> u64 {
    self.interrupt_gen.load(Ordering::Acquire)
  }
  pub(super) fn interrupt(&self) -> bool {
    ret_if!(!self.is_active() || !self.is_running(), false);
    self.interrupt_gen.fetch_add(1, Ordering::AcqRel);
    fence(Ordering::SeqCst);
    self.cancel_notify.get().inspect(|n| n.notify_waiters());
    true
  }
  fn uncount_if_needed(&self, prev: u8, shard: Option<&Shard>) {
    ret_if!(prev & FLAG_COUNTED == 0);
    let _ = shard.map(|s| s.sync.active_count.fetch_sub(1, Ordering::AcqRel)).or_else(|| self.shard.upgrade().map(|s| s.sync.active_count.fetch_sub(1, Ordering::AcqRel)));
  }
  pub(super) fn transition_flags(&self, set_mask: u8, clear_mask: u8) -> u8 {
    self.flags.try_update(Ordering::AcqRel, Ordering::Acquire, |c| Some((c | set_mask) & !clear_mask).filter(|&n| n != c)).unwrap_or_else(|c| c)
  }
  field_getters!(
    pub(super) name -> Option<&str>: |s| s.extra.as_deref().and_then(|e| e.name.as_deref()),
    pub(super) group -> Option<&str>: |s| s.extra.as_deref().and_then(|e| e.group.as_deref()),
    pub(super) name_arc -> Option<Arc<str>>: |s| s.extra.as_deref().and_then(|e| e.name.clone()),
    pub(super) group_arc -> Option<Arc<str>>: |s| s.extra.as_deref().and_then(|e| e.group.clone()),
    pub(super) exclusion_calendar_arc -> Option<Arc<ExclusionCalendar>>: |s| s.with_opts(|o| o.exclusion_calendar.clone()).flatten(),
    pub(super) overlap_policy -> OverlapPolicy: |s| s.with_opts(|o| o.overlap).flatten().unwrap_or_default(),
    pub(super) kind -> TimerKind: |s| [TimerKind::After, TimerKind::Every, TimerKind::Cron, TimerKind::At, TimerKind::FixedDelay, TimerKind::Custom][s.kind.load(Ordering::Acquire).min(5) as usize],
    pub(super) has_reached_max_runs -> bool: |s| s.with_opts(|o| o.max_runs).flatten().is_some_and(|max| s.runs() >= max),
    pub(super) is_active -> bool: |s| !s.has_flag(FLAG_CANCELLED | FLAG_FINISHED) && !s.signal.is_aborted(),
    pub(super) is_paused -> bool: |s| s.has_flag(FLAG_PAUSED) && s.is_active(),
    pub(super) runs -> u64: |s| s.runs.load(Ordering::Acquire),
    pub(super) cancel_grace_period -> Option<Duration>: |s| s.with_opts(|o| o.cancel_grace_period).flatten(),
    pub(super) max_concurrent_runs -> usize: |s| s.with_opts(|o| o.max_concurrent_runs).flatten().unwrap_or(DEFAULT_MAX_CONCURRENT_RUNS),
    pub(super) max_pending_triggers -> u32: |s| s.with_opts(|o| o.max_pending_triggers).flatten().unwrap_or(DEFAULT_MAX_PENDING_TRIGGERS),
    pub(super) max_buffered_runs -> usize: |s| s.with_opts(|o| o.max_buffered_runs).flatten().unwrap_or(DEFAULT_MAX_BUFFERED_RUNS),
    pub(super) misfire_threshold -> Duration: |s| s.with_opts(|o| o.misfire_threshold).flatten().unwrap_or(DEFAULT_MISFIRE_THRESHOLD),
    pub(super) priority -> i32: |s| s.with_opts(|o| o.priority).flatten().unwrap_or(DEFAULT_PRIORITY),
    pub(super) retry_policy -> Option<RetryPolicy>: |s| s.with_opts(|o| o.retry_policy).flatten(),
  );
  #[inline]
  pub(super) fn is_within_end_at(&self, ts_ms: i64) -> bool {
    self.with_opts(|o| o.end_at_ms).flatten().is_none_or(|end| ts_ms <= end)
  }
  #[inline]
  pub(super) fn has_flag(&self, mask: u8) -> bool {
    self.flags.load(Ordering::Acquire) & mask != 0
  }
  #[inline]
  pub(super) fn defers_schedule_while_running(&self, flags: u8) -> bool {
    flags & FLAG_RUNNING != 0 && (matches!(self.kind(), TimerKind::After | TimerKind::At | TimerKind::FixedDelay) || matches!(self.overlap_policy(), OverlapPolicy::Skip | OverlapPolicy::BufferOne))
  }
  #[inline]
  pub(super) fn set_removal_reason(&self, reason: TimerRemovalReason) {
    let _ = self.removal_reason.compare_exchange(0, reason as u8, Ordering::AcqRel, Ordering::Acquire);
  }
  #[inline]
  pub(super) fn suppress_removal_event(&self) {
    self.flags.fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel);
  }
  #[inline]
  pub(super) fn set_next_run_ms(&self, ts: Option<i64>) {
    self.next_run_ms.store(ts.unwrap_or(NONE_TS), Ordering::Release);
  }
  #[inline]
  pub(super) fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  #[inline]
  pub(super) fn next_run_ms(&self) -> Option<i64> {
    (self.is_active() && !self.is_paused() && !self.has_flag(FLAG_STOPPED) && !self.has_reached_max_runs())
      .then(|| self.next_run_ms.load(Ordering::Acquire))
      .filter(|&ts| ts != NONE_TS && self.is_within_end_at(ts))
  }
  #[inline]
  pub(super) fn record_run(&self, ts_ms: i64) -> (u64, Option<i64>) {
    let prev = self.previous_run_ms.swap(ts_ms, Ordering::AcqRel);
    let next = self.runs.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    (next, (prev != NONE_TS).then_some(prev))
  }
  pub(super) fn finish_oneshot(&self, completed_normally: bool, shard: &Shard, sched: &Scheduler) -> bool {
    let prev = self.transition_flags(if completed_normally { FLAG_FINISHED } else { FLAG_FINISHED | FLAG_CANCELLED }, FLAG_RUNNING | FLAG_COUNTED);
    self.uncount_if_needed(prev, Some(shard));
    (prev & FLAG_RUNNING != 0).then(|| sched.dec_running(shard));
    (!completed_normally && prev & FLAG_CANCELLED == 0).then(|| self.wake_cancel_waiters(prev));
    prev & FLAG_EVICTED != 0
  }
  pub(super) fn mark_terminal(&self, set_mask: u8, shard: Option<&Shard>) -> (bool, bool) {
    let prev = self.transition_flags(set_mask, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, shard);
    let newly_cancelled = set_mask & FLAG_CANCELLED != 0 && prev & FLAG_CANCELLED == 0;
    newly_cancelled.then(|| self.wake_cancel_waiters(prev));
    (newly_cancelled, prev & FLAG_EVICTED != 0)
  }
}

/// Cancellable, controllable handle returned by timer scheduling methods.
#[derive(Debug, Clone)]
pub struct TimerHandle(pub(super) Option<Arc<JobState>>);

macro_rules! timer_handle_opt_getters {
  ($( $(#[$meta:meta])* $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $(
      $(#[$meta])*
      pub fn $fn_name(&self) -> Option<$ty> {
        self.0.as_deref().and_then(|s| s.with_opts(|o| o.$field).flatten())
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
    misfire_threshold => misfire_threshold: Duration,
    priority => priority: i32,
    run_timeout => run_timeout: Duration,
    jitter => jitter: Duration,
    initial_delay => initial_delay: Duration,
    failure_policy => failure_policy: FailurePolicy,
    retry_policy => retry_policy: RetryPolicy,
    max_consecutive_failures => max_consecutive_failures: u64,
    pause_after_consecutive_failures => pause_after_consecutive_failures: u64,
    overlap => overlap: OverlapPolicy,
    cancel_grace_period => cancel_grace_period: Duration,
    max_concurrent_runs => max_concurrent_runs: usize,
    max_pending_triggers => max_pending_triggers: u32,
    max_buffered_runs => max_buffered_runs: usize,
    #[cfg(feature = "cron-tz")]
    dst_policy => dst_policy: DstPolicy,
  );
  #[cfg(feature = "cron-tz")]
  pub fn timezone(&self) -> Option<CronTimeZone> {
    self.0.as_deref().and_then(|s| s.with_opts(|o| o.timezone.clone()).flatten())
  }
  field_getters!(
    pub id -> u64: |h| h.0.as_deref().map_or(0, |s| s.id),
    pub exclusion_calendar -> Option<Arc<ExclusionCalendar>>: |h| h.0.as_deref().and_then(JobState::exclusion_calendar_arc),
    pub name -> Option<&str>: |h| h.0.as_deref().and_then(JobState::name),
    pub group -> Option<&str>: |h| h.0.as_deref().and_then(JobState::group),
    pub kind -> Option<TimerKind>: |h| h.0.as_deref().map(JobState::kind),
    pub is_cancelled -> bool: |h| h.0.as_deref().is_none_or(JobState::is_cancelled),
    pub is_active -> bool: |h| h.0.as_deref().is_some_and(JobState::is_active),
    pub is_paused -> bool: |h| h.0.as_deref().is_some_and(JobState::is_paused),
    pub is_running -> bool: |h| h.0.as_deref().is_some_and(JobState::is_running),
    pub next_run -> Option<i64>: |h| h.0.as_deref().and_then(JobState::next_run_ms),
    pub previous_run -> Option<i64>: |h| h.0.as_deref().and_then(|s| load_ts(&s.previous_run_ms)),
    pub runs -> u64: |h| h.0.as_deref().map_or(0, JobState::runs),
    pub error_count -> u64: |h| h.0.as_deref().map_or(0, |s| s.error_count.load(Ordering::Acquire)),
    pub consecutive_failures -> u64: |h| h.0.as_deref().map_or(0, |s| s.consecutive_failures.load(Ordering::Acquire)),
    pub last_error_at -> Option<i64>: |h| h.0.as_deref().and_then(|s| load_ts(&s.last_error_at_ms)),
    pub last_run_duration -> Option<Duration>: |h| h.0.as_deref().and_then(|s| load_ts(&s.last_run_duration_ms)).map(|ms| Duration::from_millis(ms as u64)),
    pub pause -> bool: |h| h.0.as_deref().is_some_and(|s| s.shard.upgrade().is_some_and(|sh| Shard::pause_job(&sh, s.id))),
    pub resume -> bool: |h| h.0.as_deref().is_some_and(|s| s.shard.upgrade().is_some_and(|sh| Shard::resume_job(&sh, s.id))),
    pub trigger -> bool: |h| h.0.as_deref().is_some_and(|s| s.shard.upgrade().is_some_and(|sh| Shard::trigger_job(&sh, s.id))),
    /// Cooperatively interrupts any currently in-flight execution of this job without cancelling its future schedule.
    /// Returns `true` only if the job is active and currently running.
    pub interrupt -> bool: |h| h.0.as_deref().is_some_and(JobState::interrupt),
  );
  pub fn dispose(&self) {
    self.cancel();
  }
  pub fn reschedule(&self, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let s = self.0.as_deref().ok_or(ScheduleError::UnsupportedReschedule)?;
    s.shard.upgrade().ok_or(ScheduleError::UnsupportedReschedule)?.reschedule_job(None, s.id, schedule, false).map(|_| ())
  }
  /// Updates schedule options (exclusion calendar, jitter, overlap policy, end bounds, failure limits, etc.)
  /// in place on this active job without cancelling or recreating it.
  #[allow(clippy::needless_pass_by_value)]
  pub fn update_options(&self, update: JobOptionsUpdate) -> Result<(), ScheduleError> {
    let s = self.0.as_deref().ok_or(ScheduleError::UnsupportedReschedule)?;
    s.shard.upgrade().ok_or(ScheduleError::UnsupportedReschedule)?.update_options(None, s.id, &update, false).map(|_| ())
  }
  /// Deterministically replays missed occurrences of this repeating schedule within `[request.start_at_ms, request.end_at_ms]`,
  /// respecting exclusion calendars, overlap policies, and bounded replay limits.
  pub fn backfill(&self, request: BackfillRequest) -> Result<BackfillOutcome, ScheduleError> {
    let s = self.0.as_deref().ok_or(ScheduleError::UnsupportedReschedule)?;
    s.shard.upgrade().ok_or(ScheduleError::UnsupportedReschedule)?.backfill_job(None, s.id, &request, false)?.ok_or(ScheduleError::UnsupportedReschedule)
  }
  pub fn cancel(&self) {
    let Some(s) = self.0.as_deref() else { return };
    s.set_removal_reason(TimerRemovalReason::Cancelled);
    let shard = (!s.has_flag(FLAG_EVICTED)).then(|| s.shard.upgrade()).flatten();
    let (changed, evicted) = s.mark_terminal(FLAG_CANCELLED, shard.as_deref());
    (!evicted).then(|| shard.inspect(|sh| sh.remove_job_fast(s.id, changed)));
  }
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    let Some(s) = self.0.as_deref().filter(|_| count > 0) else { return Vec::new() };
    let limit = s.with_opts(|o| o.max_runs).flatten().map_or(count, |max| usize::try_from(max.saturating_sub(s.runs())).map_or(count, |r| count.min(r)));
    let Some(mut cur) = (limit > 0).then(|| s.next_run_ms()).flatten() else { return Vec::new() };
    ret_if!(matches!(s.kind(), TimerKind::After | TimerKind::At | TimerKind::FixedDelay) || limit == 1, vec![cur]);
    let Some(shard) = s.shard.upgrade() else { return Vec::new() };
    let spec = match lock(&shard.inner).get_by_id(s.id).map(|(_, j)| &j.body) {
      Some(JobBody::Repeat(rb)) => rb.spec.clone(),
      Some(JobBody::After(..)) => return vec![cur],
      None => return Vec::new(),
    };
    let mut out = Vec::with_capacity(limit.min(1024));
    out.push(cur);
    let base_runs = s.runs();
    for step in 1..limit {
      let Some(next) = spec.next_fire_ms_at(s, cur, base_runs.saturating_add(step as u64)) else { break };
      if next <= cur {
        break;
      }
      out.push(next);
      cur = next;
    }
    out
  }
}
