use super::split_chunk;
use crate::CronSchedule;
use cordis_core::{AbortSignal, lock::lock};
use std::sync::{Arc, Mutex, atomic::*};
use std::time::Duration;
use tokio::{sync::Notify, time::Instant};

pub(super) const FLAG_CANCELLED: u8 = 1;
pub(super) const FLAG_FINISHED: u8 = 2;
pub(super) const FLAG_PAUSED: u8 = 4;
pub(super) const FLAG_RUNNING: u8 = 8;
pub(super) const FLAG_TRIGGER: u8 = 16;
pub(super) const NONE_TS: i64 = i64::MIN;
pub(super) type WaitTarget = (Option<Instant>, Duration, Option<i64>);

/// Kind of scheduled timer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TimerKind {
  After = 0,
  Every = 1,
  Cron = 2,
  At = 3,
  FixedDelay = 4,
}

#[derive(Debug)]
pub(super) enum ScheduleMeta {
  After,
  Every(Duration),
  Cron(CronSchedule),
}
impl ScheduleMeta {
  pub(super) fn target(&self, now: Instant, now_ms: i64, arg: Result<Duration, i64>) -> WaitTarget {
    let (delay, ts) = match self {
      Self::After | Self::Every(_) => {
        let d = if let Self::Every(p) = self { *p } else { arg.unwrap_or(Duration::ZERO) };
        (d, i64::try_from(d.as_millis()).ok().and_then(|ms| now_ms.checked_add(ms)))
      }
      Self::Cron(sched) => {
        let Some(next_ms) = sched.next_utc_millis_after(arg.err().unwrap_or(now_ms)) else { return (None, Duration::ZERO, None) };
        (Duration::from_millis(u64::try_from(next_ms.saturating_sub(now_ms).max(0)).unwrap_or(u64::MAX)), Some(next_ms))
      }
    };
    let (dl, rem) = split_chunk(now, delay);
    (dl, rem, ts)
  }
}

#[derive(Debug)]
pub(super) struct TimerState {
  pub(super) kind: TimerKind,
  pub(super) flags: AtomicU8,
  pub(super) next_run_ms: AtomicI64,
  pub(super) previous_run_ms: AtomicI64,
  pub(super) runs: AtomicU64,
  pub(super) origin: (Instant, i64),
  pub(super) meta: ScheduleMeta,
  pub(super) wait: Mutex<WaitTarget>,
  pub(super) notify: Notify,
  pub(super) signal: AbortSignal,
}
impl TimerState {
  pub(super) fn now_ms(&self, now: Instant) -> i64 {
    let e = now.saturating_duration_since(self.origin.0);
    self.origin.1.saturating_add(i64::try_from(e.as_secs().saturating_mul(1_000).saturating_add(u64::from(e.subsec_millis()))).unwrap_or(i64::MAX))
  }
  pub(super) fn has_flag(&self, mask: u8) -> bool {
    self.flags.load(Ordering::Acquire) & mask != 0
  }
  pub(super) fn is_active(&self) -> bool {
    !self.has_flag(FLAG_CANCELLED | FLAG_FINISHED) && !self.signal.is_aborted()
  }
  pub(super) fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  pub(super) fn next_run_ms(&self) -> Option<i64> {
    (self.is_active() && !self.has_flag(FLAG_PAUSED)).then(|| self.next_run_ms.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS)
  }
  fn set_paused(&self, pause: bool) -> bool {
    let mut w = lock(&self.wait);
    ret_if!(!self.is_active() || self.has_flag(FLAG_PAUSED) == pause || (pause && self.kind == TimerKind::After && self.has_flag(FLAG_RUNNING)), false);
    if pause {
      (self.kind == TimerKind::After).then(|| *w = (None, w.0.map_or(w.1, |dl| dl.saturating_duration_since(Instant::now()).saturating_add(w.1)), None));
      self.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
      self.next_run_ms.store(NONE_TS, Ordering::Release);
    } else {
      let (now, rem) = (Instant::now(), w.1);
      *w = self.meta.target(now, self.now_ms(now), Ok(rem));
      self.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
      self.next_run_ms.store(w.2.unwrap_or(NONE_TS), Ordering::Release);
    }
    drop(w);
    self.notify.notify_waiters();
    true
  }
}

/// Cancellable, controllable handle returned by [`super::TimerService::after_in`], `every_in`, and `cron_in`.
#[derive(Debug, Clone)]
pub struct TimerHandle(pub(super) Option<Arc<TimerState>>);

macro_rules! handle_getters {
  ($($name:ident -> $ty:ty : |$s:ident| $body:expr),* $(,)?) => {
    $(#[inline] pub fn $name(&self) -> $ty { let $s = self; $body })*
  };
}
impl TimerHandle {
  handle_getters!(
    kind -> Option<TimerKind>: |h| h.0.as_deref().map(|s| s.kind),
    is_active -> bool: |h| h.0.as_deref().is_some_and(TimerState::is_active),
    is_cancelled -> bool: |h| h.0.as_deref().is_none_or(TimerState::is_cancelled),
    is_paused -> bool: |h| h.0.as_deref().is_some_and(|s| s.has_flag(FLAG_PAUSED) && s.is_active()),
    is_running -> bool: |h| h.0.as_deref().is_some_and(|s| s.has_flag(FLAG_RUNNING)),
    next_run -> Option<i64>: |h| h.0.as_deref().and_then(TimerState::next_run_ms),
    previous_run -> Option<i64>: |h| h.0.as_deref().map(|s| s.previous_run_ms.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS),
    runs -> u64: |h| h.0.as_deref().map_or(0, |s| s.runs.load(Ordering::Acquire)),
    pause -> bool: |h| h.0.as_deref().is_some_and(|s| s.set_paused(true)),
    resume -> bool: |h| h.0.as_deref().is_some_and(|s| s.set_paused(false)),
    trigger -> bool: |h| h.0.as_deref().is_some_and(|s| {
      ret_if!(!s.is_active() || (s.kind == TimerKind::After && s.has_flag(FLAG_RUNNING)), false);
      s.flags.fetch_or(FLAG_TRIGGER, Ordering::AcqRel);
      s.notify.notify_waiters();
      true
    }),
    cancel -> (): |h| if let Some(s) = h.0.as_deref() { s.flags.fetch_or(FLAG_CANCELLED, Ordering::AcqRel); s.next_run_ms.store(NONE_TS, Ordering::Release); s.notify.notify_waiters(); },
    dispose -> (): |h| h.cancel(),
  );
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    let Some((s, mut cur)) = self.0.as_deref().filter(|_| count > 0).and_then(|s| s.next_run_ms().map(|c| (s, c))) else { return Vec::new() };
    let mut out = Vec::with_capacity(count.min(1024));
    out.push(cur);
    while out.len() < count {
      let Some(n) = (match &s.meta {
        ScheduleMeta::Every(p) => cur.checked_add(i64::try_from(p.as_millis()).unwrap_or(i64::MAX).max(1)),
        ScheduleMeta::Cron(sched) => sched.next_utc_millis_after(cur).filter(|&n| n > cur),
        ScheduleMeta::After => None,
      }) else {
        break;
      };
      out.push(n);
      cur = n;
    }
    out
  }
}
