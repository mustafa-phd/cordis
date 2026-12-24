use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Poll;
use std::time::Duration;

use cordis_core::{AbortSignal, Context, CoreError, FiberState, Service};
use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};

use crate::CronSchedule;

const CRON_MAX_SLICE_MS: u64 = 30_000;
const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
const MIN_INTERVAL: Duration = Duration::from_millis(1);
const FLAG_CANCELLED: u8 = 1;
const FLAG_FINISHED: u8 = 2;

struct CancelState {
  flags: AtomicU8,
  notify: Notify,
  signal: AbortSignal,
}
impl fmt::Debug for CancelState {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("CancelState").field("cancelled", &self.is_cancelled()).field("finished", &(self.flags.load(Ordering::Acquire) & FLAG_FINISHED != 0)).finish()
  }
}
impl CancelState {
  fn new(signal: AbortSignal) -> Self {
    Self { flags: AtomicU8::new(0), notify: Notify::new(), signal }
  }
  fn cancel(&self) {
    if self.flags.fetch_or(FLAG_CANCELLED, Ordering::AcqRel) & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
    }
  }
  fn mark_finished(&self) {
    self.flags.fetch_or(FLAG_FINISHED, Ordering::Release);
  }
  fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  fn is_active(&self) -> bool {
    self.flags.load(Ordering::Acquire) == 0 && !self.signal.is_aborted()
  }
}

struct ExitGuard {
  state: Arc<CancelState>,
  completed_normally: bool,
}
impl Drop for ExitGuard {
  fn drop(&mut self) {
    if !self.completed_normally {
      self.state.cancel();
    }
    self.state.mark_finished();
  }
}

/// Cancellable handle returned by timer scheduling methods.
#[derive(Debug, Clone)]
pub struct TimerHandle(Option<Arc<CancelState>>);
impl TimerHandle {
  /// Cancels the scheduled timer immediately.
  pub fn cancel(&self) {
    if let Some(s) = &self.0 {
      s.cancel();
    }
  }
  /// Alias for [`TimerHandle::cancel`].
  pub fn dispose(&self) {
    self.cancel();
  }
  /// Returns `true` if this handle has been cancelled.
  pub fn is_cancelled(&self) -> bool {
    self.0.as_ref().is_none_or(|s| s.is_cancelled())
  }
  /// Returns `true` if the underlying timer task is still active (neither cancelled nor finished).
  pub fn is_active(&self) -> bool {
    self.0.as_ref().is_some_and(|s| s.is_active())
  }
}

fn is_context_live(ctx: &Context) -> bool {
  let fiber = ctx.fiber();
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}

async fn catch_unwind_future<Fut: Future>(fut: Fut) -> std::thread::Result<Fut::Output> {
  let mut fut = pin!(fut);
  std::future::poll_fn(move |cx| match std::panic::catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
    Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
    Ok(Poll::Pending) => Poll::Pending,
    Err(payload) => Poll::Ready(Err(payload)),
  })
  .await
}

async fn run_guarded<Fut: Future<Output = ()>>(ctx: &Context, label: &str, f: impl FnOnce() -> Fut) -> bool {
  let res = match std::panic::catch_unwind(AssertUnwindSafe(f)) {
    Ok(fut) => catch_unwind_future(fut).await,
    Err(payload) => Err(payload),
  };
  if let Err(payload) = res {
    ctx.report_error(CoreError::from_panic(payload, label));
    return false;
  }
  true
}

fn spawn_scoped<Fut: Future<Output = bool> + Send + 'static>(ctx: &Context, build: impl FnOnce(Context, Arc<CancelState>) -> Fut) -> TimerHandle {
  let signal = ctx.fiber().signal();
  if signal.is_aborted() || !is_context_live(ctx) {
    return TimerHandle(None);
  }
  let state = Arc::new(CancelState::new(signal));
  let guard_state = Arc::clone(&state);
  let task_ctx = ctx.clone();
  let body = build(ctx.clone(), Arc::clone(&state));
  let Ok(tracked) = ctx.fiber().task(async move {
    let mut exit_guard = ExitGuard { state: guard_state, completed_normally: false };
    let completed = {
      let st = &exit_guard.state;
      let mut notified = pin!(st.notify.notified());
      notified.as_mut().enable();
      if st.is_cancelled() || !is_context_live(&task_ctx) {
        return;
      }
      let mut aborted = pin!(st.signal.aborted());
      let mut body = pin!(body);
      std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() { Poll::Ready(false) } else { body.as_mut().poll(cx) }).await
    };
    exit_guard.completed_normally = completed && !exit_guard.state.is_cancelled();
  }) else {
    return TimerHandle(None);
  };
  tokio::spawn(tracked);
  TimerHandle(Some(state))
}

async fn sleep_checked(sleep: &mut Pin<&mut Sleep>, start: Instant, delay: Duration) {
  let mut now = start;
  loop {
    let rem = delay.saturating_sub(now.saturating_duration_since(start));
    if rem.is_zero() {
      return;
    }
    let Some(d) = now.checked_add(rem.min(MAX_SLEEP_CHUNK)) else {
      return std::future::pending().await;
    };
    sleep.as_mut().reset(d);
    sleep.as_mut().await;
    if delay <= MAX_SLEEP_CHUNK {
      return;
    }
    now = Instant::now();
  }
}

/// Stateless `"std:timer"` service delegating to fiber-scoped Tokio timers.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  /// Runs `task` once after `delay` scoped to `ctx`, cancelling automatically if `ctx`'s fiber disposes first.
  pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
    let start = Instant::now();
    spawn_scoped(ctx, |ctx, state| async move {
      let mut sleep = pin!(tokio::time::sleep_until(start));
      sleep_checked(&mut sleep, start, delay).await;
      if state.is_cancelled() || !is_context_live(&ctx) {
        return false;
      }
      run_guarded(&ctx, "timer after", move || task).await
    })
  }
  /// Runs `task` repeatedly every `period` scoped to `ctx` with non-overlapping `MissedTickBehavior::Delay`.
  pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, mut task: F) -> TimerHandle {
    let (period, mut next) = (period.max(MIN_INTERVAL), Instant::now());
    spawn_scoped(ctx, |ctx, state| async move {
      let mut sleep = pin!(tokio::time::sleep_until(next));
      loop {
        let deadline = next.checked_add(period);
        sleep_checked(&mut sleep, next, period).await;
        if state.is_cancelled() || !is_context_live(&ctx) {
          return false;
        }
        let _ = run_guarded(&ctx, "timer every", &mut task).await;
        let now = Instant::now();
        next = deadline.filter(|&d| d.checked_add(period).is_some_and(|n| n > now)).unwrap_or(now);
      }
    })
  }
  /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, mut task: F) -> TimerHandle {
    if !is_context_live(ctx) {
      return TimerHandle(None);
    }
    let (os_start, tokio_start, mut cursor_ms) = (std::time::Instant::now(), Instant::now(), cordis_core::now_epoch_ms() as i64);
    let now_ms = move || {
      let lead = tokio_start.elapsed().checked_sub(os_start.elapsed()).map_or(0, |d| i64::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(i64::MAX));
      (cordis_core::now_epoch_ms() as i64).saturating_add(lead)
    };
    spawn_scoped(ctx, |ctx, state| async move {
      let mut sleep = pin!(tokio::time::sleep_until(tokio_start));
      while let Some(next_ms) = schedule.next_utc_millis_after(cursor_ms) {
        while !state.is_cancelled() {
          let rem = next_ms.saturating_sub(now_ms());
          if rem <= 0 {
            break;
          }
          let Some(d) = Instant::now().checked_add(Duration::from_millis((rem as u64).min(CRON_MAX_SLICE_MS))) else {
            return std::future::pending().await;
          };
          sleep.as_mut().reset(d);
          sleep.as_mut().await;
        }
        if state.is_cancelled() || !is_context_live(&ctx) {
          return false;
        }
        let _ = run_guarded(&ctx, "timer cron", &mut task).await;
        cursor_ms = next_ms.max(now_ms());
      }
      true
    })
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
