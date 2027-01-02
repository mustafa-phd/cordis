use super::scheduler::{MAX_SLEEP_CHUNK, MIN_INTERVAL, is_context_live};
use cordis_core::{AbortSignal, Context, CoreError};
use std::{fmt, future::Future, pin::pin, task::Poll, time::Duration};
use tokio::runtime::Handle;
use tokio::time::{Instant, Interval, MissedTickBehavior as TokioMissedTickBehavior};

/// Policy controlling how [`TimerInterval`] handles ticks that were missed because the caller was slow to poll [`TimerInterval::tick`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum MissedTickBehavior {
  /// Fires missed ticks immediately in rapid succession until the interval catches up to the current time.
  Burst,
  /// Reschedules the next tick one full period from the current time, abandoning the original phase.
  Delay,
  /// Skips missed ticks and aligns the next tick to the next scheduled multiple of the period.
  #[default]
  Skip,
}

impl MissedTickBehavior {
  #[inline]
  const fn into_tokio(self) -> TokioMissedTickBehavior {
    match self {
      Self::Burst => TokioMissedTickBehavior::Burst,
      Self::Delay => TokioMissedTickBehavior::Delay,
      Self::Skip => TokioMissedTickBehavior::Skip,
    }
  }
}

fn timeout_error(ctx: &Context, duration: Duration) -> CoreError {
  CoreError::Timeout { component: Some(ctx.fiber().name()), phase: "timer timeout".to_owned(), timeout_ms: Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)) }
}

pub(super) async fn sleep_in(ctx: &Context, delay: Duration) -> Result<(), CoreError> {
  let signal = ctx.fiber().signal();
  if signal.is_aborted() || !is_context_live(ctx) {
    return Err(CoreError::Disposed);
  }
  if delay.is_zero() {
    return Ok(());
  }
  if Handle::try_current().is_err() {
    return Err(CoreError::Disposed);
  }
  let mut aborted = pin!(signal.aborted());
  let target = Instant::now().checked_add(delay);
  let mut remaining = delay;
  while !remaining.is_zero() {
    let chunk = remaining.min(MAX_SLEEP_CHUNK);
    let mut sleep = pin!(tokio::time::sleep(chunk));
    std::future::poll_fn(|cx| {
      if signal.is_aborted() || !is_context_live(ctx) || aborted.as_mut().poll(cx).is_ready() {
        return Poll::Ready(Err(CoreError::Disposed));
      }
      if sleep.as_mut().poll(cx).is_ready() {
        return Poll::Ready(Ok(()));
      }
      Poll::Pending
    })
    .await?;
    remaining = target.map_or_else(|| remaining.saturating_sub(chunk), |deadline| deadline.saturating_duration_since(Instant::now()));
  }
  Ok(())
}

pub(super) async fn timeout_in<F: Future>(ctx: &Context, duration: Duration, future: F) -> Result<F::Output, CoreError> {
  let signal = ctx.fiber().signal();
  if signal.is_aborted() || !is_context_live(ctx) {
    return Err(CoreError::Disposed);
  }
  let mut future = pin!(future);
  if duration.is_zero() {
    return std::future::poll_fn(|cx| {
      if signal.is_aborted() || !is_context_live(ctx) {
        return Poll::Ready(Err(CoreError::Disposed));
      }
      match future.as_mut().poll(cx) {
        Poll::Ready(val) => Poll::Ready(Ok(val)),
        Poll::Pending => Poll::Ready(Err(timeout_error(ctx, duration))),
      }
    })
    .await;
  }
  if Handle::try_current().is_err() {
    return Err(CoreError::Disposed);
  }
  let mut deadline = pin!(sleep_in(ctx, duration));
  std::future::poll_fn(|cx| {
    if signal.is_aborted() || !is_context_live(ctx) {
      return Poll::Ready(Err(CoreError::Disposed));
    }
    if let Poll::Ready(val) = future.as_mut().poll(cx) {
      return Poll::Ready(Ok(val));
    }
    match deadline.as_mut().poll(cx) {
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
      Poll::Ready(Ok(())) => Poll::Ready(Err(timeout_error(ctx, duration))),
      Poll::Pending => Poll::Pending,
    }
  })
  .await
}

enum IntervalState {
  Native(Interval),
  Chunked { next_deadline: Option<Instant>, fallback_delay: Duration },
}

fn make_interval_state(first_delay: Duration, period: Duration, behavior: MissedTickBehavior) -> IntervalState {
  let first_deadline = Instant::now().checked_add(first_delay);
  if first_delay <= MAX_SLEEP_CHUNK
    && period <= MAX_SLEEP_CHUNK
    && let Some(start) = first_deadline
  {
    let mut interval = tokio::time::interval_at(start, period);
    interval.set_missed_tick_behavior(behavior.into_tokio());
    IntervalState::Native(interval)
  } else {
    IntervalState::Chunked { next_deadline: first_deadline, fallback_delay: first_delay }
  }
}

/// Fiber-scoped repeating async interval ticker returned by [`super::TimerService::interval_in`].
pub struct TimerInterval {
  ctx: Context,
  signal: AbortSignal,
  period: Duration,
  missed_tick_behavior: MissedTickBehavior,
  state: Option<IntervalState>,
}

impl fmt::Debug for TimerInterval {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TimerInterval").field("period", &self.period).field("missed_tick_behavior", &self.missed_tick_behavior).field("disposed", &self.is_disposed()).finish()
  }
}

impl TimerInterval {
  pub(super) fn new(ctx: &Context, period: Duration) -> Self {
    let signal = ctx.fiber().signal();
    let clamped = period.max(MIN_INTERVAL);
    let missed_tick_behavior = MissedTickBehavior::default();
    let state = (!signal.is_aborted() && is_context_live(ctx) && Handle::try_current().is_ok()).then(|| make_interval_state(clamped, clamped, missed_tick_behavior));
    Self { ctx: ctx.clone(), signal, period: clamped, missed_tick_behavior, state }
  }

  /// Returns the effective repeating period (clamped to at least 1ms).
  #[inline]
  pub const fn period(&self) -> Duration {
    self.period
  }

  /// Returns the currently configured [`MissedTickBehavior`].
  #[inline]
  pub const fn missed_tick_behavior(&self) -> MissedTickBehavior {
    self.missed_tick_behavior
  }

  /// Configures how missed ticks are handled by subsequent [`Self::tick`] calls.
  pub fn set_missed_tick_behavior(&mut self, behavior: MissedTickBehavior) {
    self.missed_tick_behavior = behavior;
    if let Some(IntervalState::Native(interval)) = self.state.as_mut() {
      interval.set_missed_tick_behavior(behavior.into_tokio());
    }
  }

  /// Builder-style variant of [`Self::set_missed_tick_behavior`].
  pub fn with_missed_tick_behavior(mut self, behavior: MissedTickBehavior) -> Self {
    self.set_missed_tick_behavior(behavior);
    self
  }

  /// Resets the interval so the next tick completes one full period from now.
  pub fn reset(&mut self) {
    self.reset_after(self.period);
  }

  /// Resets the interval so the next tick completes immediately, and subsequent ticks resume on the configured period.
  pub fn reset_immediately(&mut self) {
    if self.is_disposed() {
      self.state = None;
      return;
    }
    match self.state.as_mut() {
      Some(IntervalState::Native(interval)) => interval.reset_immediately(),
      Some(IntervalState::Chunked { next_deadline, fallback_delay }) => {
        *next_deadline = Some(Instant::now());
        *fallback_delay = Duration::ZERO;
      }
      None => {}
    }
  }

  /// Resets the interval so the next tick completes after `after` from now, and subsequent ticks resume on the configured period.
  pub fn reset_after(&mut self, after: Duration) {
    if self.is_disposed() {
      self.state = None;
      return;
    }
    if after <= MAX_SLEEP_CHUNK && self.period <= MAX_SLEEP_CHUNK && Instant::now().checked_add(after).is_some() {
      match self.state.as_mut() {
        Some(IntervalState::Native(interval)) => interval.reset_after(after),
        Some(IntervalState::Chunked { .. }) => {
          self.state = Some(make_interval_state(after, self.period, self.missed_tick_behavior));
        }
        None => {}
      }
    } else if self.state.is_some() {
      self.state = Some(IntervalState::Chunked { next_deadline: Instant::now().checked_add(after), fallback_delay: after });
    }
  }

  /// Returns `true` if this interval's owning fiber or context has been disposed.
  pub fn is_disposed(&self) -> bool {
    self.state.is_none() || self.signal.is_aborted() || !is_context_live(&self.ctx)
  }

  /// Waits for the next interval tick, returning `Err(CoreError::Disposed)` immediately if the fiber disposes.
  pub async fn tick(&mut self) -> Result<Instant, CoreError> {
    if self.is_disposed() {
      self.state = None;
      return Err(CoreError::Disposed);
    }
    let period = self.period;
    let behavior = self.missed_tick_behavior;
    let res = match self.state.as_mut() {
      None => Err(CoreError::Disposed),
      Some(IntervalState::Native(interval)) => {
        let mut aborted = pin!(self.signal.aborted());
        std::future::poll_fn(|cx| {
          if self.signal.is_aborted() || !is_context_live(&self.ctx) || aborted.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(CoreError::Disposed));
          }
          interval.poll_tick(cx).map(Ok)
        })
        .await
      }
      Some(IntervalState::Chunked { next_deadline, fallback_delay }) => {
        let remaining = next_deadline.map_or(*fallback_delay, |dl| dl.saturating_duration_since(Instant::now()));
        sleep_in(&self.ctx, remaining).await.map(|()| {
          let now = Instant::now();
          *fallback_delay = period;
          *next_deadline = match (*next_deadline, behavior) {
            (Some(dl), MissedTickBehavior::Burst) => dl.checked_add(period),
            (Some(_), MissedTickBehavior::Delay) | (None, _) => now.checked_add(period),
            (Some(dl), MissedTickBehavior::Skip) => {
              let elapsed_nanos = now.saturating_duration_since(dl).as_nanos();
              let period_nanos = period.as_nanos().max(1);
              let steps = elapsed_nanos / period_nanos + 1;
              u32::try_from(steps).ok().and_then(|s| period.checked_mul(s)).and_then(|d| dl.checked_add(d)).or_else(|| now.checked_add(period))
            }
          };
          now
        })
      }
    };
    if res.is_err() {
      self.state = None;
    }
    res
  }
}
