mod async_timer;
mod handle;
mod scheduled;
mod task;

pub use async_timer::{MissedTickBehavior, TimerInterval};
pub use handle::{TimerHandle, TimerKind};
pub use scheduled::ScheduledHandle;

use crate::CronSchedule;
use cordis_core::{AbortSignal, Context, CoreError, FiberState, Service};
use std::{future::Future, pin::pin, task::Poll, time::Duration};
use tokio::{sync::Notify, time::Instant};

pub(super) const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
pub(super) const MIN_INTERVAL: Duration = Duration::from_millis(1);

#[inline]
pub(super) fn is_context_live(ctx: &Context) -> bool {
  let f = ctx.fiber();
  matches!(f.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (f.is_root() || ctx.generation() == f.generation())
}
#[inline]
pub(super) fn split_chunk(now: Instant, delay: Duration) -> (Option<Instant>, Duration) {
  if delay <= MAX_SLEEP_CHUNK { (now.checked_add(delay), Duration::ZERO) } else { (now.checked_add(MAX_SLEEP_CHUNK), delay.saturating_sub(MAX_SLEEP_CHUNK)) }
}
pub(super) fn poll_chunk(now: Instant, dl: &mut Option<Instant>, rem: &mut Duration) -> Option<Instant> {
  ret_if!(dl.is_some_and(|d| d > now), *dl);
  ret_if!(rem.is_zero(), None);
  let chunk = (*rem).min(MAX_SLEEP_CHUNK);
  (*dl, *rem) = (now.checked_add(chunk), rem.saturating_sub(chunk));
  *dl
}
pub(super) async fn sleep_until_or_wake(dl: Option<Instant>, signal: &AbortSignal, notify: &Notify, mut stop: impl FnMut() -> bool) -> bool {
  let (mut notified, mut aborted) = (pin!(notify.notified()), pin!(signal.aborted()));
  notified.as_mut().enable();
  ret_if!(stop(), false);
  let mut sleep = pin!(tokio::time::sleep_until(dl.unwrap_or_else(Instant::now)));
  std::future::poll_fn(|cx| {
    ret_if!(stop() || aborted.as_mut().poll(cx).is_ready() || notified.as_mut().poll(cx).is_ready(), Poll::Ready(false));
    if dl.is_some() && sleep.as_mut().poll(cx).is_ready() { Poll::Ready(true) } else { Poll::Pending }
  })
  .await
}

/// Stateless `"std:timer"` service providing fiber-scoped Tokio timers.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  pub async fn sleep_in(&self, ctx: &Context, delay: Duration) -> Result<(), CoreError> {
    async_timer::sleep_in(ctx, delay).await
  }
  pub async fn timeout_in<F: Future>(&self, ctx: &Context, duration: Duration, future: F) -> Result<F::Output, CoreError> {
    async_timer::timeout_in(ctx, duration, future).await
  }
  pub fn interval_in(&self, ctx: &Context, period: Duration) -> TimerInterval {
    TimerInterval::new(ctx, period)
  }
  pub fn debounce_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, cb: F) -> ScheduledHandle<T> {
    ScheduledHandle::new(ctx, delay, None, cb)
  }
  pub fn throttle_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, trailing: bool, cb: F) -> ScheduledHandle<T> {
    ScheduledHandle::new(ctx, delay, Some(trailing), cb)
  }
  pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
    let mut once = Some(task);
    task::spawn_timer(ctx, TimerKind::After, handle::ScheduleMeta::After, Some(delay), "timer after", move || once.take())
  }
  pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, mut task: F) -> TimerHandle {
    task::spawn_timer(ctx, TimerKind::Every, handle::ScheduleMeta::Every(period.max(MIN_INTERVAL)), None, "timer every", move || Some(task()))
  }
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, mut task: F) -> TimerHandle {
    task::spawn_timer(ctx, TimerKind::Cron, handle::ScheduleMeta::Cron(schedule), None, "timer cron", move || Some(task()))
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
