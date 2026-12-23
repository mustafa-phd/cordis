//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.
#![forbid(unsafe_code)]

pub mod cron {
  //! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

  use std::{fmt, str::FromStr};

  use serde::{Deserialize, Serialize};

  const SECS_PER_DAY: i64 = 86_400;
  pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
  pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;
  const MONTHS: [[u8; 3]; 12] = [*b"JAN", *b"FEB", *b"MAR", *b"APR", *b"MAY", *b"JUN", *b"JUL", *b"AUG", *b"SEP", *b"OCT", *b"NOV", *b"DEC"];
  const DAYS: [[u8; 3]; 7] = [*b"SUN", *b"MON", *b"TUE", *b"WED", *b"THU", *b"FRI", *b"SAT"];
  const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct CronError(String);

  impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.0)
    }
  }
  impl std::error::Error for CronError {}

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct CronSchedule {
    expression: String,
    second: u64,
    minute: u64,
    hour: u32,
    day_of_month: u32,
    month: u16,
    day_of_week: u8,
    dom_wildcard: bool,
    dow_wildcard: bool,
    utc_offset_secs: i32,
  }

  impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, CronError> {
      let trimmed = expr.trim();
      if trimmed.is_empty() {
        return Err(CronError("cron expression is empty".into()));
      }
      let expanded = match trimmed.to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => "0 0 0 1 1 *",
        "@monthly" => "0 0 0 1 * *",
        "@weekly" => "0 0 0 * * 0",
        "@daily" | "@midnight" => "0 0 0 * * *",
        "@hourly" => "0 0 * * * *",
        _ if trimmed.starts_with('@') => return Err(CronError(format!("unknown cron preset: {trimmed}"))),
        _ => trimmed,
      };
      let parts: Vec<&str> = expanded.split_whitespace().collect();
      let [s, m, h, d, mo, dw] = match parts.as_slice() {
        [m, h, d, mo, dw] => ["0", *m, *h, *d, *mo, *dw],
        [s, m, h, d, mo, dw] => [*s, *m, *h, *d, *mo, *dw],
        _ => return Err(CronError(format!("expected 5 or 6 cron fields, found {}", parts.len()))),
      };
      let (second, minute) = (parse_mask(s, "second", 0, 59)?, parse_mask(m, "minute", 0, 59)?);
      let (hour, day_of_month) = (parse_mask(h, "hour", 0, 23)? as u32, parse_mask(d, "day-of-month", 1, 31)? as u32);
      let (month, day_of_week) = (parse_mask(mo, "month", 1, 12)? as u16, parse_mask(dw, "day-of-week", 0, 7)? as u8);
      let (dom_wildcard, dow_wildcard) = (d == "*", dw == "*");
      if !dom_wildcard && !MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (day_of_month & (((1u64 << (md + 1)) - 2) as u32)) != 0) {
        return Err(CronError("cron month and day-of-month combination can never occur".into()));
      }
      Ok(Self { expression: trimmed.to_owned(), second, minute, hour, day_of_month, month, day_of_week, dom_wildcard, dow_wildcard, utc_offset_secs: 0 })
    }

    pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
      Self::parse(expr)?.with_utc_offset(utc_offset_secs)
    }

    pub fn with_utc_offset(mut self, utc_offset_secs: i32) -> Result<Self, CronError> {
      if !(MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&utc_offset_secs) {
        return Err(CronError(format!("UTC offset {utc_offset_secs}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})")));
      }
      self.utc_offset_secs = utc_offset_secs;
      Ok(self)
    }

    pub const fn utc_offset_secs(&self) -> i32 {
      self.utc_offset_secs
    }

    pub fn expression(&self) -> &str {
      &self.expression
    }

    pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
      let off = i64::from(self.utc_offset_secs);
      let start = after_unix_secs.checked_add(1)?.checked_add(off)?;
      let (fs, fm, fh) = (next_bit(self.second, 0)?, next_bit(self.minute, 0)?, next_bit(self.hour.into(), 0)?);
      let (days, sod) = (start.div_euclid(SECS_PER_DAY), start.rem_euclid(SECS_PER_DAY) as u32);
      let (y0, mon, dom) = civil_from_days(days);
      let mut search = days;
      if (self.month & (1 << mon)) != 0 && (self.day_mask(y0, mon) & (1 << dom)) != 0 {
        let (h, m, s) = ((sod / 3600) as u8, ((sod % 3600) / 60) as u8, (sod % 60) as u8);
        let h_ok = (self.hour & (1 << h)) != 0;
        let same = (h_ok && (self.minute & (1 << m)) != 0)
          .then(|| next_bit(self.second, s).map(|ns| (h, m, ns)))
          .flatten()
          .or_else(|| h_ok.then(|| next_bit(self.minute, m + 1).map(|nm| (h, nm, fs))).flatten())
          .or_else(|| next_bit(self.hour.into(), h + 1).map(|nh| (nh, fm, fs)));
        if let Some((nh, nm, ns)) = same {
          return compose_secs(days, nh, nm, ns)?.checked_sub(off);
        }
        search = days.checked_add(1)?;
      }
      let (sy, sm, sd) = civil_from_days(search);
      for y in sy..=sy.saturating_add(8) {
        let mut mc = if y == sy { sm } else { 1 };
        while let Some(mo) = next_bit(self.month.into(), mc) {
          if let Some(d) = next_bit(self.day_mask(y, mo).into(), if y == sy && mo == sm { sd } else { 1 }) {
            return compose_secs(days_from_civil(y, mo, d), fh, fm, fs)?.checked_sub(off);
          }
          mc = mo + 1;
        }
      }
      None
    }

    pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
      self.next_utc_secs_after(after_unix_millis.div_euclid(1_000))?.checked_mul(1_000)
    }

    fn day_mask(&self, y: i32, m: u8) -> u32 {
      let valid = ((1u64 << (u32::from(days_in_month(y, m)) + 1)) - 2) as u32;
      if self.dow_wildcard {
        return if self.dom_wildcard { valid } else { self.day_of_month & valid };
      }
      let first = ((days_from_civil(y, m, 1) + 4).rem_euclid(7)) as u8;
      let dw = self.day_of_week & 0x7F;
      let r = u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F);
      let dow_dom = ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid;
      if self.dom_wildcard { dow_dom } else { (self.day_of_month | dow_dom) & valid }
    }
  }

  impl FromStr for CronSchedule {
    type Err = CronError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
      Self::parse(s)
    }
  }

  impl fmt::Display for CronSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.expression)
    }
  }

  fn parse_mask(raw: &str, field: &str, min: u32, max: u32) -> Result<u64, CronError> {
    let (is_dow, mut mask) = (field == "day-of-week", 0u64);
    let cmax = if is_dow { 6 } else { max };
    for item in raw.split(',') {
      if item.is_empty() {
        return Err(CronError(format!("empty segment in {field} field")));
      }
      let bad = || CronError(format!("invalid token '{item}' in {field} field"));
      let (base, step) = match item.split_once('/') {
        Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => {
          let s = parse_u32(r, field, item)?;
          if s == 0 {
            return Err(CronError(format!("step value must be > 0 in {field} field")));
          }
          (l, Some(s))
        }
        Some(_) => return Err(bad()),
        None => (item, None),
      };
      let (start, end) = match base.split_once('-') {
        None if base == "*" => (min, cmax),
        Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => {
          let (a, b) = (parse_val(a, field, min, max)?, parse_val(b, field, min, max)?);
          if a > b {
            return Err(CronError(format!("invalid range {a}-{b} in {field} field")));
          }
          (a, b)
        }
        Some(_) => return Err(bad()),
        None => {
          let a = parse_val(base, field, min, max)?;
          let end = if step.is_none() {
            a
          } else if is_dow && a == 7 {
            7
          } else {
            cmax
          };
          (a, end)
        }
      };
      let (step, mut v) = (step.unwrap_or(1), start);
      while v <= end {
        mask |= 1u64 << if is_dow && v == 7 { 0 } else { v };
        let Some(n) = v.checked_add(step) else { break };
        v = n;
      }
    }
    Ok(mask)
  }

  fn parse_val(tok: &str, field: &str, min: u32, max: u32) -> Result<u32, CronError> {
    if let [a, b, c] = tok.as_bytes() {
      let up = [a.to_ascii_uppercase(), b.to_ascii_uppercase(), c.to_ascii_uppercase()];
      if let Some(v) = match field {
        "month" => MONTHS.iter().position(|m| m == &up).map(|i| i as u32 + 1),
        "day-of-week" => DAYS.iter().position(|d| d == &up).map(|i| i as u32),
        _ => None,
      } {
        return Ok(v);
      }
    }
    let v = parse_u32(tok, field, tok)?;
    (min..=max).contains(&v).then_some(v).ok_or_else(|| CronError(format!("value {v} out of range for {field} ({min}..={max})")))
  }

  fn parse_u32(s: &str, field: &str, full: &str) -> Result<u32, CronError> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten().ok_or_else(|| CronError(format!("invalid token '{full}' in {field} field")))
  }

  #[inline]
  fn next_bit(mask: u64, from: u8) -> Option<u8> {
    let s = if from < 64 { mask >> from } else { 0 };
    (s != 0).then(|| from + s.trailing_zeros() as u8)
  }

  #[inline]
  fn compose_secs(days: i64, h: u8, m: u8, s: u8) -> Option<i64> {
    days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s))
  }

  #[inline]
  fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = ((doy - (153 * mp + 2) / 5 + 1) as u8, (if mp < 10 { mp + 3 } else { mp - 9 }) as u8);
    (((yoe as i64 + era * 400) + i64::from(m <= 2)) as i32, m, d)
  }

  #[inline]
  fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
    era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468
  }

  #[inline]
  const fn days_in_month(y: i32, m: u8) -> u8 {
    match m {
      1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
      4 | 6 | 9 | 11 => 30,
      2 => 28 + ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) as u8,
      _ => 0,
    }
  }
}

pub use cron::{CronError, CronSchedule, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
  use std::future::Future;
  use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  };
  use std::time::Duration;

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
    fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle;

    /// Runs `task` repeatedly every `period` with non-overlapping `MissedTickBehavior::Delay`.
    fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, task: F) -> TimerHandle;

    /// Runs `task` on every firing instant matching `schedule`, cancelling on fiber disposal.
    fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, task: F) -> TimerHandle;
  }

  fn should_stop(signal: &AbortSignal, cancelled: &AtomicBool) -> bool {
    if signal.is_aborted() {
      cancelled.store(true, Ordering::Release);
      return true;
    }
    cancelled.load(Ordering::Acquire)
  }

  fn spawn_scoped<Fut: Future<Output = ()> + Send + 'static>(ctx: &Context, build: impl FnOnce(AbortSignal, Arc<AtomicBool>) -> Fut) -> TimerHandle {
    let signal = ctx.fiber().signal();
    if signal.is_aborted() {
      return TimerHandle::cancelled();
    }
    let (cancelled, cancel_notify) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
    let (task_cancelled, task_notify) = (Arc::clone(&cancelled), Arc::clone(&cancel_notify));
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
    fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle {
      let deadline = Instant::now() + delay;
      spawn_scoped(self, |signal, cancelled| async move {
        tokio::time::sleep_until(deadline).await;
        if !should_stop(&signal, &cancelled) {
          task.await;
        }
      })
    }

    fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, mut task: F) -> TimerHandle {
      let period = period.max(Duration::from_nanos(1));
      let first = Instant::now() + period;
      spawn_scoped(self, |signal, cancelled| async move {
        let mut ticks = tokio::time::interval_at(first, period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
          ticks.tick().await;
          if should_stop(&signal, &cancelled) {
            return;
          }
          task().await;
        }
      })
    }

    fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, mut task: F) -> TimerHandle {
      let (base_wall_ms, base_instant) = (cordis_core::now_epoch_ms() as i64, Instant::now());
      spawn_scoped(self, |signal, cancelled| async move {
        let mut cursor_ms = base_wall_ms;
        let mut sleep = std::pin::pin!(tokio::time::sleep_until(base_instant));
        loop {
          let Some(next_ms) = schedule.next_utc_millis_after(cursor_ms) else {
            return;
          };
          let offset_ms = next_ms.saturating_sub(base_wall_ms).max(0) as u64;
          sleep.as_mut().reset(base_instant + Duration::from_millis(offset_ms));
          sleep.as_mut().await;
          if should_stop(&signal, &cancelled) {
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

    pub fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle {
      self.ctx.after(delay, task)
    }

    pub fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, task: F) -> TimerHandle {
      self.ctx.every(period, task)
    }

    pub fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, task: F) -> TimerHandle {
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
