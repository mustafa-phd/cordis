use super::exec::{compute_bounded_jitter, compute_delay_plan};
use super::{NextSchedule, RepeatPlan, split_sleep_chunk};
use crate::CronSchedule;
use crate::service::handle::{ActiveCancelHandle, JobContext, JobExtra, JobState, NONE_TS};
use crate::service::types::{FailurePolicy, JobOptions, OverlapPolicy, ScheduleError, TimerRemovalReason};
use cordis_core::{BoxFuture, CoreError};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::time::Instant;

pub(in crate::service) enum AfterTask {
  Unit(BoxFuture<'static, ()>),
  Outcome(BoxFuture<'static, RunOutcome>),
  WithContext(Box<dyn FnOnce(JobContext) -> BoxFuture<'static, RunOutcome> + Send>),
}

pub(in crate::service) type RepeatTaskFn = (bool, Box<dyn FnMut(Option<JobContext>) -> BoxFuture<'static, RunOutcome> + Send>);

pub(in crate::service) trait RepeatTask<Fut>: Send + 'static {
  fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(self) -> RepeatTaskFn
  where
    Fut: Future<Output = Out> + Send + 'static;
}

pub(in crate::service) struct ZeroArgTask<F>(pub(in crate::service) F);
impl<F: FnMut() -> Fut + Send + 'static, Fut> RepeatTask<Fut> for ZeroArgTask<F> {
  fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(mut self) -> RepeatTaskFn
  where
    Fut: Future<Output = Out> + Send + 'static,
  {
    (
      false,
      Box::new(move |_jctx| {
        let fut = (self.0)();
        Box::pin(async move { fut.await.into_run_outcome() })
      }),
    )
  }
}

pub(in crate::service) struct CtxTask<F>(pub(in crate::service) F);
impl<F: FnMut(JobContext) -> Fut + Send + 'static, Fut> RepeatTask<Fut> for CtxTask<F> {
  fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(mut self) -> RepeatTaskFn
  where
    Fut: Future<Output = Out> + Send + 'static,
  {
    (
      true,
      Box::new(move |jctx| {
        let Some(jctx) = jctx else {
          return Box::pin(std::future::ready(RunOutcome::Cancelled));
        };
        let fut = (self.0)(jctx);
        Box::pin(async move { fut.await.into_run_outcome() })
      }),
    )
  }
}

pub(in crate::service) trait IntoRunOutcome {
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

pub(in crate::service) enum RunOutcome {
  Completed,
  Failed(CoreError),
  Cancelled,
  Interrupted,
  Panicked(Box<dyn std::any::Any + Send>),
  TimedOut(Duration),
}

#[derive(Clone)]
pub(in crate::service) enum RepeatSpec {
  Every(Duration),
  FixedDelay(Duration),
  Cron(Arc<CronSchedule>, i64),
}
impl RepeatSpec {
  pub(super) fn label(&self) -> &'static str {
    match self {
      Self::Every(_) => "timer every",
      Self::FixedDelay(_) => "timer fixed_delay",
      Self::Cron(..) => "timer cron",
    }
  }
  pub(in crate::service) fn next_fire_ms(&self, state: &JobState, cur_ms: i64) -> Option<i64> {
    let (cal, end_at_ms) = (state.exclusion_calendar(), state.opts().and_then(|o| o.end_at_ms));
    match self {
      Self::Every(p) => i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0).and_then(|ms| {
        let cand = cur_ms.checked_add(ms)?;
        let cand = state.opts().and_then(|o| o.start_at_ms).map_or(cand, |s| cand.max(s));
        if let Some(cal) = cal { cal.next_allowed_every_ms(cand, ms, end_at_ms) } else { Some(cand) }
      }),
      Self::FixedDelay(_) => None,
      Self::Cron(cron, _) => {
        let eff = state.opts().and_then(|o| o.start_at_ms).map_or(cur_ms, |s| cur_ms.max(s.saturating_sub(1)));
        if let Some(cal) = cal { cal.next_allowed_cron_ms(cron, eff, end_at_ms) } else { cron.next_utc_millis_after(eff) }
      }
    }
    .filter(|&ts| state.is_within_end_at(ts))
  }
  pub(super) fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    matches!(self, Self::Cron(..)) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some() || o.exclusion_calendar.is_some())
  }
  pub(super) fn initial_next(&self, now: Instant, now_ms: i64, saved_rem: Option<Duration>, initial_delay: Option<Duration>) -> NextSchedule {
    match self {
      Self::Every(period) | Self::FixedDelay(period) => Some(Ok((saved_rem.or(initial_delay).unwrap_or(*period), None))),
      Self::Cron(..) => saved_rem.map_or(Some(Err(now_ms)), |delay| Some(Ok((delay, now.checked_add(delay))))),
    }
  }
  pub(super) fn plan(&mut self, state: &JobState, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    match next {
      Some(Ok((delay, logical))) => {
        let period_ms = match self {
          Self::Every(p) => i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0),
          Self::FixedDelay(_) | Self::Cron(..) => None,
        };
        compute_delay_plan(state, now, now_ms, delay, logical, period_ms)
      }
      Some(Err(cursor)) => {
        let Self::Cron(cron, next_ts) = self else { return None };
        ret_if!(state.has_reached_max_runs(), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
        let end_at_ms = state.opts().and_then(|o| o.end_at_ms);
        let eff = state.opts().and_then(|o| o.start_at_ms).map_or(cursor, |s| cursor.max(s.saturating_sub(1)));
        let next = if let Some(cal) = state.exclusion_calendar() {
          let mut candidate = cal.next_allowed_cron_ms(cron, eff, end_at_ms);
          if let Some(ts) = candidate
            && ts <= now_ms
            && cal.is_excluded_ms(now_ms)
          {
            candidate = cal.next_allowed_ms(now_ms, end_at_ms);
          }
          candidate
        } else {
          cron.next_utc_millis_after(eff)
        }
        .filter(|&ts| state.is_within_end_at(ts));
        *next_ts = next.unwrap_or(NONE_TS);
        state.set_next_run_ms(next);
        let target_ms = next?;
        let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
        let (chunk, rem) = split_sleep_chunk(now, base_delay.saturating_add(compute_bounded_jitter(state, now_ms, Some(target_ms))));
        Some(RepeatPlan { deadline: chunk, remaining: rem, logical_deadline: None, target_ms: Some(target_ms), wc_anchored: false })
      }
      None => None,
    }
  }
}

pub(in crate::service) struct RepeatBody {
  pub(in crate::service) spec: RepeatSpec,
  pub(super) task_fn: Option<RepeatTaskFn>,
  pub(super) logical_deadline: Option<Instant>,
  pub(super) scheduled_ms: Option<i64>,
  pub(super) resched_gen: u64,
  pub(super) run_gen: u64,
  pub(super) active_cancel: Option<ActiveCancelHandle>,
}

impl RepeatBody {
  pub(super) fn new(spec: RepeatSpec, task: RepeatTaskFn) -> Self {
    Self { spec, task_fn: Some(task), logical_deadline: None, scheduled_ms: None, resched_gen: 0, run_gen: 0, active_cancel: None }
  }
  pub(super) fn cron_target(&self) -> Option<i64> {
    if let RepeatSpec::Cron(_, ts) = &self.spec
      && *ts != NONE_TS
    {
      Some(*ts)
    } else {
      None
    }
  }
  pub(super) fn can_dispatch(&self, policy: OverlapPolicy) -> bool {
    self.task_fn.is_some() || (policy == OverlapPolicy::CancelOther && self.active_cancel.is_some())
  }
}

pub(in crate::service) enum JobBody {
  After(Option<AfterTask>, Option<i64>),
  Repeat(Box<RepeatBody>),
}
impl JobBody {
  pub(super) fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    match self {
      Self::After(_, target) => target.is_some() || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some() || o.exclusion_calendar.is_some()),
      Self::Repeat(rb) => rb.spec.is_wall_clock(opts),
    }
  }
}

pub(in crate::service) fn validate_options(mut options: JobOptions) -> Result<Option<Box<JobExtra>>, ScheduleError> {
  ensure!(options.start_at_ms.zip(options.end_at_ms).is_none_or(|(s, e)| s <= e), ScheduleError::InvalidWindow);
  ensure!(!options.run_timeout.is_some_and(|d| d.is_zero()), ScheduleError::InvalidTimeout);
  ensure!(options.max_consecutive_failures != Some(0), ScheduleError::InvalidFailurePolicy);
  ensure!(options.max_concurrent_runs != Some(0) && options.max_pending_triggers != Some(0), ScheduleError::InvalidConcurrencyLimit);
  ensure!(
    !matches!(options.failure_policy, Some(FailurePolicy::Backoff { initial_delay, max_delay, multiplier }) if initial_delay.is_zero() || max_delay < initial_delay || multiplier == 0),
    ScheduleError::InvalidFailurePolicy
  );
  #[cfg(feature = "cron-tz")]
  if let Some(tz) = options.timezone.take() {
    options.timezone = Some(tz.validate().map_err(|_| ScheduleError::InvalidTimezone)?);
  }
  if let Some(cal) = options.exclusion_calendar.as_deref() {
    cal.validate().map_err(|_| ScheduleError::InvalidCalendar)?;
  }
  Ok((options != JobOptions::default()).then(|| {
    let (name, group) = (options.name.take().map(Arc::from), options.group.take().map(Arc::from));
    Box::new(JobExtra { name, group, options, allow_all_active: AtomicUsize::new(0) })
  }))
}
