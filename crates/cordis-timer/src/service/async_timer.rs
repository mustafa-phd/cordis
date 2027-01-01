use super::scheduler::{MAX_SLEEP_CHUNK, MIN_INTERVAL, is_context_live};
use cordis_core::{AbortSignal, Context, CoreError};
use std::{fmt, future::Future, pin::pin, task::Poll, time::Duration};
use tokio::runtime::Handle;
use tokio::time::{Instant, Interval, MissedTickBehavior};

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
    remaining = remaining.saturating_sub(chunk);
  }
  Ok(())
}

enum IntervalState {
  Native(Interval),
  Chunked { period: Duration, next_deadline: Option<Instant> },
}

/// Fiber-scoped repeating async interval ticker returned by [`super::TimerService::interval_in`].
pub struct TimerInterval {
  ctx: Context,
  signal: AbortSignal,
  state: Option<IntervalState>,
}

impl fmt::Debug for TimerInterval {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TimerInterval").field("disposed", &self.is_disposed()).finish()
  }
}

impl TimerInterval {
  pub(super) fn new(ctx: &Context, period: Duration) -> Self {
    let signal = ctx.fiber().signal();
    let state = (!signal.is_aborted() && is_context_live(ctx) && Handle::try_current().is_ok()).then(|| {
      let clamped = period.max(MIN_INTERVAL);
      let first_deadline = Instant::now().checked_add(clamped);
      if clamped <= MAX_SLEEP_CHUNK
        && let Some(start) = first_deadline
      {
        let mut interval = tokio::time::interval_at(start, clamped);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        IntervalState::Native(interval)
      } else {
        IntervalState::Chunked { period: clamped, next_deadline: first_deadline }
      }
    });
    Self { ctx: ctx.clone(), signal, state }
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
      Some(IntervalState::Chunked { period, next_deadline }) => {
        let period = *period;
        let remaining = next_deadline.map_or(period, |dl| dl.saturating_duration_since(Instant::now()));
        sleep_in(&self.ctx, remaining).await.map(|()| {
          let now = Instant::now();
          *next_deadline = match *next_deadline {
            Some(dl) => {
              let elapsed_nanos = now.saturating_duration_since(dl).as_nanos();
              let period_nanos = period.as_nanos().max(1);
              let steps = elapsed_nanos / period_nanos + 1;
              u32::try_from(steps).ok().and_then(|s| period.checked_mul(s)).and_then(|d| dl.checked_add(d)).or_else(|| now.checked_add(period))
            }
            None => now.checked_add(period),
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
