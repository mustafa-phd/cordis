use super::exec::{compute_bounded_jitter, compute_delay_plan};
use super::{NextSchedule, RepeatPlan, split_sleep_chunk};
use crate::CronSchedule;
use crate::service::handle::{ActiveCancelHandle, JobContext, JobExtra, JobState, NONE_TS};
use crate::service::types::{FailurePolicy, JobOptions, OverlapPolicy, RetryPolicy, ScheduleError, TimerRemovalReason};
use cordis_core::{BoxFuture, CoreError};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

pub(in crate::service) enum AfterTask {
  Unit(BoxFuture<'static, ()>),
  WithContext(Box<dyn FnOnce(JobContext) -> BoxFuture<'static, RunOutcome> + Send>),
  Factory(RepeatTaskFn),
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
    self.next_fire_ms_at(state, cur_ms, state.runs())
  }
  pub(in crate::service) fn next_fire_ms_at(&self, state: &JobState, cur_ms: i64, _sim_runs: u64) -> Option<i64> {
    let (start_at_ms, end_at_ms) = state.with_opts(|o| (o.start_at_ms, o.end_at_ms)).unwrap_or((None, None));
    match self {
      Self::Every(p) => i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0).and_then(|ms| {
        let cand = cur_ms.checked_add(ms)?;
        Some(start_at_ms.map_or(cand, |s| cand.max(s)))
      }),
      Self::FixedDelay(_) => None,
      Self::Cron(cron, _) => {
        let eff = start_at_ms.map_or(cur_ms, |s| cur_ms.max(s.saturating_sub(1)));
        cron.next_utc_millis_after(eff)
      }
    }
    .filter(|&ts| end_at_ms.is_none_or(|end| ts <= end))
  }
  pub(super) fn enumerate_window(&self, state: &JobState, start_at_ms: i64, end_at_ms: i64, max_runs: usize) -> Option<(Vec<i64>, bool)> {
    let (job_start, job_end) = state.with_opts(|o| (o.start_at_ms, o.end_at_ms)).unwrap_or((None, None));
    let eff_start = job_start.map_or(start_at_ms, |s| start_at_ms.max(s));
    let eff_end = job_end.map_or(end_at_ms, |e| end_at_ms.min(e));
    let mut out = Vec::new();
    let mut truncated = false;
    match self {
      Self::FixedDelay(_) => return None,
      _ if eff_start > eff_end => return Some((out, false)),
      Self::Every(p) => {
        let Some(period_ms) = i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0) else { return Some((out, false)) };
        let mut cur = eff_start;
        out.reserve(max_runs.min(256));
        while cur <= eff_end {
          if out.len() == max_runs {
            truncated = true;
            break;
          }
          out.push(cur);
          let Some(next) = cur.checked_add(period_ms).filter(|&ts| ts <= eff_end) else { break };
          if next <= cur {
            break;
          }
          cur = next;
        }
      }
      Self::Cron(cron, _) => {
        out.reserve(max_runs.min(256));
        let mut cursor = eff_start.saturating_sub(1);
        while let Some(ts) = cron.next_utc_millis_after(cursor).filter(|&ts| ts <= eff_end) {
          if ts < eff_start || ts <= cursor {
            break;
          }
          if out.len() == max_runs {
            truncated = true;
            break;
          }
          out.push(ts);
          cursor = ts;
        }
      }
    }
    Some((out, truncated))
  }
  pub(super) fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    matches!(self, Self::Cron(..)) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some())
  }
  pub(super) fn initial_next(&self, now: Instant, now_ms: i64, saved_rem: Option<Duration>, initial_delay: Option<Duration>) -> NextSchedule {
    match self {
      Self::Every(period) | Self::FixedDelay(period) => NextSchedule::Delay(saved_rem.or(initial_delay).unwrap_or(*period), None),
      Self::Cron(..) => saved_rem.map_or(NextSchedule::Cursor(now_ms), |delay| NextSchedule::Delay(delay, now.checked_add(delay))),
    }
  }
  pub(super) fn plan(&mut self, state: &JobState, now: Instant, now_ms: i64, next: &NextSchedule) -> Option<RepeatPlan> {
    match *next {
      NextSchedule::Delay(delay, logical) => {
        let period_ms = match self {
          Self::Every(p) => i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0),
          Self::FixedDelay(_) | Self::Cron(..) => None,
        };
        compute_delay_plan(state, now, now_ms, delay, logical, period_ms)
      }
      NextSchedule::Cursor(cursor) => {
        ret_if!(state.has_reached_max_runs(), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
        let Self::Cron(cron, next_ts) = self else { return None };
        let (start_at_ms, end_at_ms) = state.with_opts(|o| (o.start_at_ms, o.end_at_ms)).unwrap_or((None, None));
        let eff = start_at_ms.map_or(cursor, |s| cursor.max(s.saturating_sub(1)));
        let next = cron.next_utc_millis_after(eff).filter(|&ts| end_at_ms.is_none_or(|end| ts <= end));
        *next_ts = next.unwrap_or(NONE_TS);
        state.set_next_run_ms(next);
        let target_ms = next?;
        let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
        let (chunk, rem) = split_sleep_chunk(now, base_delay.saturating_add(compute_bounded_jitter(state, now_ms, Some(target_ms))));
        Some(RepeatPlan { deadline: chunk, remaining: rem, logical_deadline: None, target_ms: Some(target_ms), wc_anchored: false })
      }
      NextSchedule::None => None,
    }
  }
}

#[derive(Clone, Copy)]
pub(super) struct BackfillEntry {
  pub(super) scheduled_ms: i64,
  pub(super) overlap: OverlapPolicy,
}

pub(in crate::service) struct RepeatBody {
  pub(in crate::service) spec: RepeatSpec,
  pub(super) task_fn: Option<RepeatTaskFn>,
  pub(super) logical_deadline: Option<Instant>,
  pub(super) scheduled_ms: Option<i64>,
  pub(super) resched_gen: u64,
  pub(super) run_gen: u64,
  pub(super) active_cancel: Option<ActiveCancelHandle>,
  pub(super) cancel_chain_pending: bool,
  pub(super) buffered_tick: bool,
  pub(super) buffered_ticks: VecDeque<i64>,
  pub(super) backfill_queue: VecDeque<BackfillEntry>,
}

impl RepeatBody {
  pub(super) fn new(spec: RepeatSpec, task: RepeatTaskFn) -> Self {
    Self {
      spec,
      task_fn: Some(task),
      logical_deadline: None,
      scheduled_ms: None,
      resched_gen: 0,
      run_gen: 0,
      active_cancel: None,
      cancel_chain_pending: false,
      buffered_tick: false,
      buffered_ticks: VecDeque::new(),
      backfill_queue: VecDeque::new(),
    }
  }
  pub(super) fn cron_target(&self) -> Option<i64> {
    match &self.spec {
      RepeatSpec::Cron(_, ts) if *ts != NONE_TS => Some(*ts),
      _ => None,
    }
  }
  pub(super) fn next_dispatch_policy(&self, default_policy: OverlapPolicy, pending_triggers: u32) -> OverlapPolicy {
    if pending_triggers == 0 && self.buffered_ticks.is_empty() { self.backfill_queue.front().map_or(default_policy, |e| e.overlap) } else { default_policy }
  }
  pub(super) fn can_dispatch(&self, policy: OverlapPolicy) -> bool {
    if policy == OverlapPolicy::CancelOther && self.cancel_chain_pending {
      return false;
    }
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
      Self::After(_, target) => target.is_some() || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some()),
      Self::Repeat(rb) => rb.spec.is_wall_clock(opts),
    }
  }
}

pub(super) fn validate_job_options(options: &mut JobOptions) -> Result<(), ScheduleError> {
  ensure!(options.start_at_ms.zip(options.end_at_ms).is_none_or(|(s, e)| s <= e), ScheduleError::InvalidWindow);
  ensure!(!options.run_timeout.is_some_and(|d| d.is_zero()), ScheduleError::InvalidTimeout);
  ensure!(options.max_consecutive_failures != Some(0) && options.pause_after_consecutive_failures != Some(0), ScheduleError::InvalidFailurePolicy);
  ensure!(options.max_concurrent_runs != Some(0) && options.max_pending_triggers != Some(0) && options.max_buffered_runs != Some(0), ScheduleError::InvalidConcurrencyLimit);
  ensure!(
    !matches!(options.failure_policy, Some(FailurePolicy::Backoff { initial_delay, max_delay, multiplier }) if initial_delay.is_zero() || max_delay < initial_delay || multiplier == 0),
    ScheduleError::InvalidFailurePolicy
  );
  ensure!(
    !matches!(options.retry_policy, Some(RetryPolicy { max_attempts, initial_delay, max_delay, multiplier }) if max_attempts == 0 || initial_delay.is_zero() || max_delay < initial_delay || multiplier == 0),
    ScheduleError::InvalidRetryPolicy
  );
  Ok(())
}

pub(in crate::service) type ValidatedOptions = (Option<Box<JobExtra>>, Option<JobOptions>, bool);

pub(in crate::service) fn validate_options(mut options: JobOptions) -> Result<ValidatedOptions, ScheduleError> {
  validate_job_options(&mut options)?;
  let replace_existing = std::mem::take(&mut options.replace_existing);
  let (name, group) = (options.name.take().map(Arc::from), options.group.take().map(Arc::from));
  let extra = (name.is_some() || group.is_some()).then(|| Box::new(JobExtra { name, group }));
  let opts = (options != JobOptions::default()).then_some(options);
  Ok((extra, opts, replace_existing))
}
