//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.

pub mod cron;

pub use cron::{CronError, CronSchedule, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
  use std::future::Future;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::{Duration, SystemTime, UNIX_EPOCH};

  use cordis_core::{AbortSignal, Context, Service};
  use tokio::sync::Notify;
  use tokio::time::{Instant, MissedTickBehavior};

  use crate::CronSchedule;

  /// Cancellable handle returned by timer scheduling methods.
  ///
  /// Dropping a `TimerHandle` leaves the timer running until its owning fiber
  /// disposes; call [`TimerHandle::cancel`] or [`TimerHandle::dispose`] to stop it early.
  #[derive(Debug, Clone)]
  pub struct TimerHandle {
    cancel_notify: Option<Arc<Notify>>,
    cancelled: Arc<AtomicBool>,
  }

  impl TimerHandle {
    fn cancelled() -> Self {
      Self { cancel_notify: None, cancelled: Arc::new(AtomicBool::new(true)) }
    }

    /// Cancels the scheduled timer immediately.
    pub fn cancel(&self) {
      if !self.cancelled.swap(true, Ordering::AcqRel)
        && let Some(ref notify) = self.cancel_notify
      {
        notify.notify_waiters();
      }
    }

    /// Alias for [`TimerHandle::cancel`].
    pub fn dispose(&self) {
      self.cancel();
    }

    /// Returns `true` if this handle has been cancelled.
    pub fn is_cancelled(&self) -> bool {
      self.cancelled.load(Ordering::Acquire)
    }
  }

  /// Fiber-scoped timer extension trait for [`cordis_core::Context`].
  pub trait Timers {
    /// Runs `task` once after `delay`, cancelling automatically if the fiber disposes first.
    fn after<Fut>(&self, delay: Duration, task: Fut) -> TimerHandle
    where
      Fut: Future<Output = ()> + Send + 'static;

    /// Runs `task` repeatedly every `period` with non-overlapping `MissedTickBehavior::Delay`.
    fn every<F, Fut>(&self, period: Duration, task: F) -> TimerHandle
    where
      F: FnMut() -> Fut + Send + 'static,
      Fut: Future<Output = ()> + Send + 'static;

    /// Runs `task` on every firing instant matching `schedule`, cancelling on fiber disposal.
    fn cron<F, Fut>(&self, schedule: CronSchedule, task: F) -> TimerHandle
    where
      F: FnMut() -> Fut + Send + 'static,
      Fut: Future<Output = ()> + Send + 'static;
  }

  fn now_utc_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
  }

  fn spawn_scoped<Fut>(ctx: &Context, build: impl FnOnce(AbortSignal, Arc<AtomicBool>) -> Fut) -> TimerHandle
  where
    Fut: Future<Output = ()> + Send + 'static,
  {
    let signal = ctx.fiber().signal();
    if signal.is_aborted() {
      return TimerHandle::cancelled();
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());
    let task_cancelled = Arc::clone(&cancelled);
    let task_notify = Arc::clone(&cancel_notify);
    let body = build(signal.clone(), Arc::clone(&cancelled));
    let Ok(tracked) = ctx.fiber().task(async move {
      let notified = task_notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if task_cancelled.load(Ordering::Acquire) {
        return;
      }
      let (abort_tx, mut abort_rx) = tokio::sync::oneshot::channel::<()>();
      let _abort_sub = signal.on_abort_scoped(move || {
        let _ = abort_tx.send(());
      });
      tokio::select! {
        biased;
        () = notified => {}
        _ = &mut abort_rx => {
          task_cancelled.store(true, Ordering::Release);
        }
        () = body => {}
      }
    }) else {
      return TimerHandle::cancelled();
    };
    tokio::spawn(tracked);
    TimerHandle { cancel_notify: Some(cancel_notify), cancelled }
  }

  impl Timers for Context {
    fn after<Fut>(&self, delay: Duration, task: Fut) -> TimerHandle
    where
      Fut: Future<Output = ()> + Send + 'static,
    {
      let deadline = Instant::now() + delay;
      spawn_scoped(self, |signal, cancelled| async move {
        tokio::time::sleep_until(deadline).await;
        if signal.is_aborted() {
          cancelled.store(true, Ordering::Release);
          return;
        }
        if !cancelled.load(Ordering::Acquire) {
          task.await;
        }
      })
    }

    fn every<F, Fut>(&self, period: Duration, mut task: F) -> TimerHandle
    where
      F: FnMut() -> Fut + Send + 'static,
      Fut: Future<Output = ()> + Send + 'static,
    {
      let period = period.max(Duration::from_nanos(1));
      let first = Instant::now() + period;
      spawn_scoped(self, |signal, cancelled| async move {
        let mut ticks = tokio::time::interval_at(first, period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
          ticks.tick().await;
          if signal.is_aborted() {
            cancelled.store(true, Ordering::Release);
            return;
          }
          if cancelled.load(Ordering::Acquire) {
            return;
          }
          task().await;
        }
      })
    }

    fn cron<F, Fut>(&self, schedule: CronSchedule, mut task: F) -> TimerHandle
    where
      F: FnMut() -> Fut + Send + 'static,
      Fut: Future<Output = ()> + Send + 'static,
    {
      let base_wall_ms = now_utc_ms();
      let base_instant = Instant::now();
      spawn_scoped(self, |signal, cancelled| async move {
        let mut cursor_ms = base_wall_ms;
        let mut sleep = std::pin::pin!(tokio::time::sleep_until(base_instant));
        loop {
          let Some(next_ms) = schedule.next_utc_millis_after(cursor_ms) else {
            return;
          };
          let offset_ms = next_ms.saturating_sub(base_wall_ms).max(0) as u64;
          let deadline = base_instant + Duration::from_millis(offset_ms);
          sleep.as_mut().reset(deadline);
          sleep.as_mut().await;
          if signal.is_aborted() {
            cancelled.store(true, Ordering::Release);
            return;
          }
          if cancelled.load(Ordering::Acquire) {
            return;
          }
          task().await;
          let after_ms = base_wall_ms.saturating_add(base_instant.elapsed().as_millis() as i64);
          cursor_ms = next_ms.max(after_ms);
        }
      })
    }
  }

  /// Lean `"std:timer"` service delegating to fiber-scoped Tokio timers.
  #[derive(Clone)]
  pub struct TimerService {
    ctx: Context,
  }

  impl TimerService {
    pub fn for_context(ctx: &Context) -> Self {
      Self { ctx: ctx.clone() }
    }

    pub fn after<Fut>(&self, delay: Duration, task: Fut) -> TimerHandle
    where
      Fut: Future<Output = ()> + Send + 'static,
    {
      self.ctx.after(delay, task)
    }

    pub fn every<F, Fut>(&self, period: Duration, task: F) -> TimerHandle
    where
      F: FnMut() -> Fut + Send + 'static,
      Fut: Future<Output = ()> + Send + 'static,
    {
      self.ctx.every(period, task)
    }

    pub fn cron<F, Fut>(&self, schedule: CronSchedule, task: F) -> TimerHandle
    where
      F: FnMut() -> Fut + Send + 'static,
      Fut: Future<Output = ()> + Send + 'static,
    {
      self.ctx.cron(schedule, task)
    }
  }

  impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{TimerHandle, TimerService, Timers};
