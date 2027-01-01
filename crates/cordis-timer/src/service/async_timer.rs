use super::scheduler::{MIN_INTERVAL, is_context_live};
use cordis_core::{AbortSignal, Context, CoreError};
use std::{fmt, future::Future, pin::pin, task::Poll, time::Duration};
use tokio::time::{Instant, Interval, MissedTickBehavior};

pub(super) async fn sleep_in(ctx: &Context, delay: Duration) -> Result<(), CoreError> {
  let signal = ctx.fiber().signal();
  if signal.is_aborted() || !is_context_live(ctx) {
    return Err(CoreError::Disposed);
  }
  if delay.is_zero() {
    return Ok(());
  }
  let mut aborted = pin!(signal.aborted());
  let mut sleep = pin!(tokio::time::sleep(delay));
  std::future::poll_fn(|cx| {
    if signal.is_aborted() || !is_context_live(ctx) || aborted.as_mut().poll(cx).is_ready() {
      return Poll::Ready(Err(CoreError::Disposed));
    }
    if sleep.as_mut().poll(cx).is_ready() {
      return Poll::Ready(Ok(()));
    }
    Poll::Pending
  })
  .await
}

/// Fiber-scoped repeating async interval ticker returned by [`super::TimerService::interval_in`].
pub struct TimerInterval {
  ctx: Context,
  signal: AbortSignal,
  interval: Option<Interval>,
}

impl fmt::Debug for TimerInterval {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TimerInterval").field("disposed", &self.is_disposed()).finish()
  }
}

impl TimerInterval {
  pub(super) fn new(ctx: &Context, period: Duration) -> Self {
    let signal = ctx.fiber().signal();
    let interval = (!signal.is_aborted() && is_context_live(ctx)).then(|| {
      let clamped = period.max(MIN_INTERVAL);
      let mut interval = tokio::time::interval_at(Instant::now() + clamped, clamped);
      interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
      interval
    });
    Self { ctx: ctx.clone(), signal, interval }
  }

  /// Returns `true` if this interval's owning fiber or context has been disposed.
  pub fn is_disposed(&self) -> bool {
    self.interval.is_none() || self.signal.is_aborted() || !is_context_live(&self.ctx)
  }

  /// Waits for the next interval tick, returning `Err(CoreError::Disposed)` immediately if the fiber disposes.
  pub async fn tick(&mut self) -> Result<Instant, CoreError> {
    if self.is_disposed() {
      self.interval = None;
      return Err(CoreError::Disposed);
    }
    let Some(interval) = self.interval.as_mut() else {
      return Err(CoreError::Disposed);
    };
    let mut aborted = pin!(self.signal.aborted());
    let res = std::future::poll_fn(|cx| {
      if self.signal.is_aborted() || !is_context_live(&self.ctx) || aborted.as_mut().poll(cx).is_ready() {
        return Poll::Ready(Err(CoreError::Disposed));
      }
      interval.poll_tick(cx).map(Ok)
    })
    .await;
    if res.is_err() {
      self.interval = None;
    }
    res
  }
}
