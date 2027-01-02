use super::{MAX_SLEEP_CHUNK, MIN_INTERVAL, is_context_live};
use cordis_core::{AbortSignal, Context, CoreError};
use std::{fmt, future::Future, pin::pin, task::Poll, time::Duration};
use tokio::runtime::Handle;
use tokio::time::{Instant, Interval, MissedTickBehavior as TokioMTB};

/// Policy controlling how [`TimerInterval`] handles missed ticks.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum MissedTickBehavior {
  Burst,
  Delay,
  #[default]
  Skip,
}
fn timeout_err(ctx: &Context, d: Duration) -> CoreError {
  CoreError::Timeout { component: Some(ctx.fiber().name()), phase: "timer timeout".to_owned(), timeout_ms: Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX)) }
}
pub(super) async fn sleep_in(ctx: &Context, delay: Duration) -> Result<(), CoreError> {
  let signal = ctx.fiber().signal();
  ret_if!(signal.is_aborted() || !is_context_live(ctx), Err(CoreError::Disposed));
  ret_if!(delay.is_zero(), Ok(()));
  ret_if!(Handle::try_current().is_err(), Err(CoreError::Disposed));
  let (mut aborted, target, mut rem) = (pin!(signal.aborted()), Instant::now().checked_add(delay), delay);
  while !rem.is_zero() {
    let chunk = rem.min(MAX_SLEEP_CHUNK);
    let mut sleep = pin!(tokio::time::sleep(chunk));
    std::future::poll_fn(|cx| {
      ret_if!(signal.is_aborted() || !is_context_live(ctx) || aborted.as_mut().poll(cx).is_ready(), Poll::Ready(Err(CoreError::Disposed)));
      if sleep.as_mut().poll(cx).is_ready() { Poll::Ready(Ok(())) } else { Poll::Pending }
    })
    .await?;
    rem = target.map_or_else(|| rem.saturating_sub(chunk), |dl| dl.saturating_duration_since(Instant::now()));
  }
  Ok(())
}
pub(super) async fn timeout_in<F: Future>(ctx: &Context, duration: Duration, future: F) -> Result<F::Output, CoreError> {
  let signal = ctx.fiber().signal();
  ret_if!(signal.is_aborted() || !is_context_live(ctx) || (!duration.is_zero() && Handle::try_current().is_err()), Err(CoreError::Disposed));
  let (mut future, mut deadline) = (pin!(future), pin!(sleep_in(ctx, duration)));
  std::future::poll_fn(|cx| {
    ret_if!(signal.is_aborted() || !is_context_live(ctx), Poll::Ready(Err(CoreError::Disposed)));
    if let Poll::Ready(v) = future.as_mut().poll(cx) {
      return Poll::Ready(Ok(v));
    }
    ret_if!(duration.is_zero(), Poll::Ready(Err(timeout_err(ctx, duration))));
    deadline.as_mut().poll(cx).map(|r| r.and_then(|()| Err(timeout_err(ctx, duration))))
  })
  .await
}

enum IntervalState {
  Native(Interval),
  Chunked(Option<Instant>, Duration),
}
const fn to_tokio(b: MissedTickBehavior) -> TokioMTB {
  [TokioMTB::Burst, TokioMTB::Delay, TokioMTB::Skip][b as usize]
}
fn make_interval_state(first: Duration, period: Duration, behavior: MissedTickBehavior) -> IntervalState {
  let dl = Instant::now().checked_add(first);
  match dl.filter(|_| first <= MAX_SLEEP_CHUNK && period <= MAX_SLEEP_CHUNK) {
    Some(start) => {
      let mut iv = tokio::time::interval_at(start, period);
      iv.set_missed_tick_behavior(to_tokio(behavior));
      IntervalState::Native(iv)
    }
    None => IntervalState::Chunked(dl, first),
  }
}

/// Fiber-scoped repeating async interval ticker returned by [`super::TimerService::interval_in`].
pub struct TimerInterval {
  ctx: Context,
  signal: AbortSignal,
  period: Duration,
  behavior: MissedTickBehavior,
  state: Option<IntervalState>,
}
impl fmt::Debug for TimerInterval {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TimerInterval").field("period", &self.period).field("missed_tick_behavior", &self.behavior).field("disposed", &self.is_disposed()).finish()
  }
}
impl TimerInterval {
  pub(super) fn new(ctx: &Context, period: Duration) -> Self {
    let (signal, clamped, behavior) = (ctx.fiber().signal(), period.max(MIN_INTERVAL), MissedTickBehavior::default());
    let state = (!signal.is_aborted() && is_context_live(ctx) && Handle::try_current().is_ok()).then(|| make_interval_state(clamped, clamped, behavior));
    Self { ctx: ctx.clone(), signal, period: clamped, behavior, state }
  }
  pub const fn period(&self) -> Duration {
    self.period
  }
  pub const fn missed_tick_behavior(&self) -> MissedTickBehavior {
    self.behavior
  }
  pub fn set_missed_tick_behavior(&mut self, behavior: MissedTickBehavior) {
    self.behavior = behavior;
    if let Some(IntervalState::Native(iv)) = self.state.as_mut() {
      iv.set_missed_tick_behavior(to_tokio(behavior));
    }
  }
  pub fn with_missed_tick_behavior(mut self, behavior: MissedTickBehavior) -> Self {
    self.set_missed_tick_behavior(behavior);
    self
  }
  pub fn reset(&mut self) {
    self.reset_after(self.period);
  }
  pub fn reset_immediately(&mut self) {
    self.reset_after(Duration::ZERO);
  }
  pub fn reset_after(&mut self, after: Duration) {
    ret_if!(self.is_disposed(), self.state = None);
    self.state = Some(make_interval_state(after, self.period, self.behavior));
  }
  pub fn is_disposed(&self) -> bool {
    self.state.is_none() || self.signal.is_aborted() || !is_context_live(&self.ctx)
  }
  pub async fn tick(&mut self) -> Result<Instant, CoreError> {
    ret_if!(self.is_disposed(), {
      self.state = None;
      Err(CoreError::Disposed)
    });
    let (period, behavior) = (self.period, self.behavior);
    let res = match self.state.as_mut() {
      None => Err(CoreError::Disposed),
      Some(IntervalState::Native(iv)) => {
        let mut aborted = pin!(self.signal.aborted());
        std::future::poll_fn(|cx| {
          if self.signal.is_aborted() || !is_context_live(&self.ctx) || aborted.as_mut().poll(cx).is_ready() { Poll::Ready(Err(CoreError::Disposed)) } else { iv.poll_tick(cx).map(Ok) }
        })
        .await
      }
      Some(IntervalState::Chunked(next_dl, fb)) => sleep_in(&self.ctx, next_dl.map_or(*fb, |dl| dl.saturating_duration_since(Instant::now()))).await.map(|()| {
        let now = Instant::now();
        *fb = period;
        *next_dl = match (*next_dl, behavior) {
          (Some(dl), MissedTickBehavior::Burst) => dl.checked_add(period),
          (Some(_), MissedTickBehavior::Delay) | (None, _) => now.checked_add(period),
          (Some(dl), MissedTickBehavior::Skip) => {
            let steps = now.saturating_duration_since(dl).as_nanos() / period.as_nanos().max(1) + 1;
            u32::try_from(steps).ok().and_then(|s| period.checked_mul(s)).and_then(|d| dl.checked_add(d)).or_else(|| now.checked_add(period))
          }
        };
        now
      }),
    };
    res.is_err().then(|| self.state = None);
    res
  }
}
