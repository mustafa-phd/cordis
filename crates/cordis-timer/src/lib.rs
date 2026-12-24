//! Fiber-scoped Tokio timers and zero-dependency bitmask cron scheduler for Cordis.
#![forbid(unsafe_code)]

pub mod cron {
  //! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

  use std::{fmt, iter::FusedIterator, str::FromStr};

  use serde::{Deserialize, Deserializer, Serialize, Serializer};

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

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct CronSchedule {
    expression: String,
    second: u64,
    minute: u64,
    hour: u32,
    day_of_month: u32,
    dom_last_offsets: u32,
    dom_last_weekday: bool,
    dom_nearest_weekday: u32,
    month: u16,
    day_of_week: u8,
    dow_last: u8,
    dow_nth: u64,
    dom_wildcard: bool,
    dow_wildcard: bool,
    utc_offset_secs: i32,
  }

  #[derive(Debug, Clone)]
  pub struct CronUpcoming<'a> {
    schedule: &'a CronSchedule,
    cursor: Option<i64>,
    millis: bool,
  }

  impl Iterator for CronUpcoming<'_> {
    type Item = i64;

    fn next(&mut self) -> Option<Self::Item> {
      let after = self.cursor?;
      let next = if self.millis { self.schedule.next_utc_millis_after(after) } else { self.schedule.next_utc_secs_after(after) };
      self.cursor = next;
      next
    }
  }

  impl FusedIterator for CronUpcoming<'_> {}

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
      let (hour, month) = (parse_mask(h, "hour", 0, 23)? as u32, parse_mask(mo, "month", 1, 12)? as u16);
      let (day_of_month, dom_last_offsets, dom_last_weekday, dom_nearest_weekday, dom_wildcard) = parse_dom(d)?;
      let (day_of_week, dow_last, dow_nth, dow_wildcard) = parse_dow(dw)?;
      if !dom_wildcard
        && dow_wildcard
        && !MAX_D.iter().enumerate().any(|(i, &md)| {
          (month & (1 << (i + 1))) != 0
            && (dom_last_weekday || ((day_of_month | dom_nearest_weekday) & (((1u64 << (u32::from(md) + 1)) - 2) as u32)) != 0 || (dom_last_offsets & ((1u32 << md) - 1)) != 0)
        })
      {
        return Err(CronError("cron month and day-of-month combination can never occur".into()));
      }
      Ok(Self {
        expression: trimmed.to_owned(),
        second,
        minute,
        hour,
        day_of_month,
        dom_last_offsets,
        dom_last_weekday,
        dom_nearest_weekday,
        month,
        day_of_week,
        dow_last,
        dow_nth,
        dom_wildcard,
        dow_wildcard,
        utc_offset_secs: 0,
      })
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

    pub fn matches_utc_secs(&self, unix_secs: i64) -> bool {
      let Some(local) = unix_secs.checked_add(i64::from(self.utc_offset_secs)) else {
        return false;
      };
      let (days, sod) = (local.div_euclid(SECS_PER_DAY), local.rem_euclid(SECS_PER_DAY) as u32);
      let (h, m, s) = ((sod / 3600) as u8, ((sod % 3600) / 60) as u8, (sod % 60) as u8);
      if (self.second & (1u64 << s)) == 0 || (self.minute & (1u64 << m)) == 0 || (self.hour & (1u32 << h)) == 0 {
        return false;
      }
      let (y, mon, dom) = civil_from_days(days);
      (self.month & (1u16 << mon)) != 0 && (self.day_mask(y, mon) & (1u32 << dom)) != 0
    }

    pub fn matches_utc_millis(&self, unix_millis: i64) -> bool {
      unix_millis.rem_euclid(1_000) == 0 && self.matches_utc_secs(unix_millis.div_euclid(1_000))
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
      for y in sy..=sy.saturating_add(40) {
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

    pub fn upcoming_utc_secs_after(&self, after_unix_secs: i64) -> CronUpcoming<'_> {
      CronUpcoming { schedule: self, cursor: Some(after_unix_secs), millis: false }
    }

    pub fn upcoming_utc_millis_after(&self, after_unix_millis: i64) -> CronUpcoming<'_> {
      CronUpcoming { schedule: self, cursor: Some(after_unix_millis), millis: true }
    }

    fn day_mask(&self, y: i64, m: u8) -> u32 {
      let dim = days_in_month(y, m);
      if dim == 0 {
        return 0;
      }
      let valid = ((1u64 << (u32::from(dim) + 1)) - 2) as u32;
      if self.dom_wildcard && self.dow_wildcard {
        return valid;
      }
      let need_first = !self.dow_wildcard || self.dom_last_weekday || self.dom_nearest_weekday != 0;
      let first = if need_first { ((days_from_civil(y, m, 1) + 4).rem_euclid(7)) as u8 } else { 0 };
      let dom = if self.dom_wildcard {
        0
      } else {
        let mut mask = self.day_of_month & valid;
        if self.dom_last_offsets != 0 {
          mask |= (self.dom_last_offsets.reverse_bits() >> (31 - dim)) & valid;
        }
        if self.dom_last_weekday {
          let lw = match (first + dim - 1) % 7 {
            0 => dim - 2,
            6 => dim - 1,
            _ => dim,
          };
          mask |= 1u32 << lw;
        }
        if self.dom_nearest_weekday != 0 {
          let w = self.dom_nearest_weekday & valid;
          let sats = w & dow_days(first, valid, 0x40);
          let suns = w & dow_days(first, valid, 0x01);
          let last_bit = 1u32 << dim;
          mask |= (w & dow_days(first, valid, 0x3E)) | ((sats & (1 << 1)) << 2) | ((sats & !(1 << 1)) >> 1) | ((suns & last_bit) >> 2) | ((suns & !last_bit) << 1);
        }
        mask
      };
      if self.dow_wildcard {
        return dom;
      }
      let mut dow_dom = dow_days(first, valid, self.day_of_week & 0x7F);
      if self.dow_last != 0 {
        dow_dom |= dow_days(first, valid, self.dow_last & 0x7F) & (0x7Fu32 << (dim - 6));
      }
      if self.dow_nth != 0 {
        let mut nth_dom = 0u32;
        for k in 0..5u32 {
          let dw = ((self.dow_nth >> (k * 7)) & 0x7F) as u8;
          if dw != 0 {
            let r = u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F);
            nth_dom |= r << (k * 7 + 1);
          }
        }
        dow_dom |= nth_dom & valid;
      }
      if self.dom_wildcard { dow_dom } else { (dom | dow_dom) & valid }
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

  #[derive(Serialize)]
  struct CronScheduleWireRef<'a> {
    expression: &'a str,
    utc_offset_secs: i32,
  }

  #[derive(Deserialize)]
  struct CronScheduleWire {
    expression: String,
    utc_offset_secs: i32,
  }

  impl Serialize for CronSchedule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      CronScheduleWireRef { expression: &self.expression, utc_offset_secs: self.utc_offset_secs }.serialize(serializer)
    }
  }

  impl<'de> Deserialize<'de> for CronSchedule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      let wire = CronScheduleWire::deserialize(deserializer)?;
      Self::parse_with_offset(&wire.expression, wire.utc_offset_secs).map_err(serde::de::Error::custom)
    }
  }

  fn parse_dom(raw: &str) -> Result<(u32, u32, bool, u32, bool), CronError> {
    if raw == "*" || raw == "?" {
      return Ok((0, 0, false, 0, true));
    }
    let (mut mask, mut last_offsets, mut last_weekday, mut nearest_weekday) = (0u32, 0u32, false, 0u32);
    for item in raw.split(',') {
      if item.is_empty() {
        return Err(CronError("empty segment in day-of-month field".into()));
      }
      let bytes = item.as_bytes();
      if item.eq_ignore_ascii_case("L") {
        last_offsets |= 1;
      } else if item.eq_ignore_ascii_case("LW") {
        last_weekday = true;
      } else if bytes.len() > 2 && bytes[0].eq_ignore_ascii_case(&b'L') && bytes[1] == b'-' {
        let n = parse_u32(&item[2..], "day-of-month", item)?;
        if !(1..=30).contains(&n) {
          return Err(CronError(format!("value {n} out of range for day-of-month L offset (1..=30)")));
        }
        last_offsets |= 1u32 << n;
      } else if bytes.last().is_some_and(|b| b.eq_ignore_ascii_case(&b'W')) {
        let day = parse_u32(&item[..item.len() - 1], "day-of-month", item)?;
        if !(1..=31).contains(&day) {
          return Err(CronError(format!("value {day} out of range for day-of-month (1..=31)")));
        }
        nearest_weekday |= 1u32 << day;
      } else {
        mask |= parse_mask_item(item, "day-of-month", 1, 31)? as u32;
      }
    }
    Ok((mask, last_offsets, last_weekday, nearest_weekday, false))
  }

  fn parse_dow(raw: &str) -> Result<(u8, u8, u64, bool), CronError> {
    if raw == "*" || raw == "?" {
      return Ok((0, 0, 0, true));
    }
    let (mut mask, mut dow_last, mut dow_nth) = (0u8, 0u8, 0u64);
    for item in raw.split(',') {
      if item.is_empty() {
        return Err(CronError("empty segment in day-of-week field".into()));
      }
      if let Some((lhs, rhs)) = item.split_once('#') {
        if lhs.is_empty() || rhs.is_empty() || rhs.contains('#') {
          return Err(CronError(format!("invalid token '{item}' in day-of-week field")));
        }
        let w = parse_val(lhs, "day-of-week", 0, 7)?;
        let w = if w == 7 { 0 } else { w };
        let nth = parse_u32(rhs, "day-of-week", item)?;
        if !(1..=5).contains(&nth) {
          return Err(CronError(format!("value {nth} out of range for day-of-week # occurrence (1..=5)")));
        }
        dow_nth |= 1u64 << ((nth - 1) * 7 + w);
      } else if item.len() > 1 && item.as_bytes().last().is_some_and(|b| b.eq_ignore_ascii_case(&b'L')) {
        let w = parse_val(&item[..item.len() - 1], "day-of-week", 0, 7)?;
        dow_last |= 1u8 << if w == 7 { 0 } else { w };
      } else {
        mask |= parse_mask_item(item, "day-of-week", 0, 7)? as u8;
      }
    }
    Ok((mask, dow_last, dow_nth, false))
  }

  fn parse_mask(raw: &str, field: &str, min: u32, max: u32) -> Result<u64, CronError> {
    let mut mask = 0u64;
    for item in raw.split(',') {
      if item.is_empty() {
        return Err(CronError(format!("empty segment in {field} field")));
      }
      mask |= parse_mask_item(item, field, min, max)?;
    }
    Ok(mask)
  }

  fn parse_mask_item(item: &str, field: &str, min: u32, max: u32) -> Result<u64, CronError> {
    let (is_dow, mut mask) = (field == "day-of-week", 0u64);
    let cmax = if is_dow { 6 } else { max };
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
  fn dow_days(first: u8, valid: u32, dw: u8) -> u32 {
    let r = u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F);
    ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid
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
  fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = ((doy - (153 * mp + 2) / 5 + 1) as u8, (if mp < 10 { mp + 3 } else { mp - 9 }) as u8);
    ((yoe as i64 + era * 400) + i64::from(m <= 2), m, d)
  }

  #[inline]
  fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
    era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468
  }

  #[inline]
  const fn days_in_month(y: i64, m: u8) -> u8 {
    match m {
      1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
      4 | 6 | 9 | 11 => 30,
      2 => 28 + ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) as u8,
      _ => 0,
    }
  }
}

pub use cron::{CronError, CronSchedule, CronUpcoming, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
  use std::future::Future;
  use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  };
  use std::time::Duration;

  use cordis_core::{AbortSignal, Context, Scoped, Service};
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

  const CRON_MAX_SLICE_MS: u64 = 30_000;
  const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);

  async fn sleep_checked(start: Instant, delay: Duration) {
    if delay <= MAX_SLEEP_CHUNK
      && let Some(deadline) = start.checked_add(delay)
    {
      tokio::time::sleep_until(deadline).await;
      return;
    }
    loop {
      let now = Instant::now();
      let remaining = delay.saturating_sub(now.saturating_duration_since(start));
      if remaining.is_zero() {
        return;
      }
      let step = remaining.min(MAX_SLEEP_CHUNK);
      let Some(deadline) = now.checked_add(step) else {
        std::future::pending::<()>().await;
        return;
      };
      tokio::time::sleep_until(deadline).await;
    }
  }

  fn effective_wall_ms<W: Fn() -> i64>(wall_clock: &W, os_start: std::time::Instant, tokio_start: Instant) -> i64 {
    let tokio_elapsed = tokio_start.elapsed();
    let os_elapsed = os_start.elapsed();
    let virtual_lead_ms = tokio_elapsed.checked_sub(os_elapsed).map_or(0, |d| i64::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(i64::MAX));
    wall_clock().saturating_add(virtual_lead_ms)
  }

  #[doc(hidden)]
  pub fn cron_with_clock<W, F, Fut>(ctx: &Context, schedule: CronSchedule, wall_clock: W, mut task: F) -> TimerHandle
  where
    W: Fn() -> i64 + Send + 'static,
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
  {
    let os_start = std::time::Instant::now();
    let tokio_start = Instant::now();
    let initial_wall_ms = wall_clock();
    spawn_scoped(ctx, |signal, cancelled| async move {
      let mut cursor_ms = initial_wall_ms;
      let mut sleep = std::pin::pin!(tokio::time::sleep_until(tokio_start));
      loop {
        let Some(next_ms) = schedule.next_utc_millis_after(cursor_ms) else {
          return;
        };
        loop {
          let now_ms = effective_wall_ms(&wall_clock, os_start, tokio_start);
          let remaining_ms = next_ms.saturating_sub(now_ms);
          if remaining_ms <= 0 {
            break;
          }
          let slice = Duration::from_millis((remaining_ms as u64).min(CRON_MAX_SLICE_MS));
          let Some(deadline) = Instant::now().checked_add(slice) else {
            std::future::pending::<()>().await;
            return;
          };
          sleep.as_mut().reset(deadline);
          sleep.as_mut().await;
          if should_stop(&signal, &cancelled) {
            return;
          }
        }
        if should_stop(&signal, &cancelled) {
          return;
        }
        task().await;
        let after_ms = effective_wall_ms(&wall_clock, os_start, tokio_start);
        cursor_ms = next_ms.max(after_ms);
      }
    })
  }

  impl Timers for Context {
    fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle {
      let start = Instant::now();
      spawn_scoped(self, |signal, cancelled| async move {
        sleep_checked(start, delay).await;
        if !should_stop(&signal, &cancelled) {
          task.await;
        }
      })
    }

    fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, mut task: F) -> TimerHandle {
      let period = period.max(Duration::from_nanos(1));
      let start = Instant::now();
      let fast_first = (period <= MAX_SLEEP_CHUNK).then(|| start.checked_add(period)).flatten();
      spawn_scoped(self, |signal, cancelled| async move {
        if let Some(first) = fast_first {
          let mut ticks = tokio::time::interval_at(first, period);
          ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
          loop {
            ticks.tick().await;
            if should_stop(&signal, &cancelled) {
              return;
            }
            task().await;
          }
        } else {
          let mut slice_start = start;
          loop {
            sleep_checked(slice_start, period).await;
            if should_stop(&signal, &cancelled) {
              return;
            }
            task().await;
            slice_start = Instant::now();
          }
        }
      })
    }

    fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, task: F) -> TimerHandle {
      cron_with_clock(self, schedule, || cordis_core::now_epoch_ms() as i64, task)
    }
  }

  /// Stateless `"std:timer"` service delegating to fiber-scoped Tokio timers.
  #[derive(Debug, Default, Clone, Copy)]
  pub struct TimerService;

  impl TimerService {
    /// Runs `task` once after `delay` scoped to `ctx`, cancelling automatically if `ctx`'s fiber disposes first.
    pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
      ctx.after(delay, task)
    }

    /// Runs `task` repeatedly every `period` scoped to `ctx` with non-overlapping `MissedTickBehavior::Delay`.
    pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle {
      ctx.every(period, task)
    }

    /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
    pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
      ctx.cron(schedule, task)
    }
  }

  impl Timers for Scoped<TimerService> {
    fn after<Fut: Future<Output = ()> + Send + 'static>(&self, delay: Duration, task: Fut) -> TimerHandle {
      self.caller().after(delay, task)
    }

    fn every<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, period: Duration, task: F) -> TimerHandle {
      self.caller().every(period, task)
    }

    fn cron<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, schedule: CronSchedule, task: F) -> TimerHandle {
      self.caller().cron(schedule, task)
    }
  }

  impl Service for TimerService {
    const NAME: &'static str = "std:timer";
    type Metadata = ();
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{TimerHandle, TimerService, Timers};

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use runtime::cron_with_clock;
