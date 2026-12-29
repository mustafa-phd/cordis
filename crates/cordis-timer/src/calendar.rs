//! Compact, zero-dependency, WASM-compatible exclusion calendars for `cordis-timer`.
use crate::cron::{CUM_DAYS, CronSchedule, SECS_PER_DAY, check_utc_offset, days_from_year_start_checked, days_in_month_leap, de_bounded_string, div_euclid_pos, dow_from_days, is_leap_year};
#[cfg(feature = "cron-tz")]
use crate::tz::CronTimeZone;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::{fmt, marker::PhantomData};

const MS_PER_DAY: i64 = SECS_PER_DAY * 1_000;
const SECS_PER_DAY_U32: u32 = SECS_PER_DAY as u32;

/// Maximum number of epoch-day holiday entries permitted in an [`ExclusionCalendar`].
pub const MAX_CALENDAR_HOLIDAYS: usize = 4096;
/// Maximum number of normalized daily blackout windows permitted in an [`ExclusionCalendar`].
pub const MAX_CALENDAR_DAILY_WINDOWS: usize = 64;
/// Maximum number of normalized millisecond maintenance ranges permitted in an [`ExclusionCalendar`].
pub const MAX_CALENDAR_RANGES: usize = 1024;
/// Maximum number of exclusion [`CronSchedule`] rules permitted in an [`ExclusionCalendar`].
pub const MAX_CALENDAR_CRON_RULES: usize = 16;
/// Hard cap on skip-jump iterations when searching for the next non-excluded fire timestamp.
pub const MAX_CALENDAR_SKIP_ITERATIONS: usize = 512;

/// Error returned when constructing, validating, or deserializing an [`ExclusionCalendar`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CalendarError(String);
impl<'de> Deserialize<'de> for CalendarError {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de_bounded_string::<4096, D>(d).map(Self)
  }
}
impl fmt::Display for CalendarError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for CalendarError {}

/// Immutable exclusion calendar supporting O(1) weekday bitmasks, O(log N) holiday lists,
/// daily second-of-day blackout windows, millisecond maintenance ranges, and exclusion cron rules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ExclusionCalendar {
  excluded_weekdays: u8,
  holidays: Vec<i64>,
  daily_windows: Vec<(u32, u32)>,
  ranges_ms: Vec<(i64, i64)>,
  cron_rules: Vec<CronSchedule>,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
}

fn de_bounded_vec<'de, T: Deserialize<'de>, const MAX: usize, D: Deserializer<'de>>(d: D) -> Result<Vec<T>, D::Error> {
  struct BoundedVecVisitor<T, const MAX: usize>(PhantomData<T>);
  impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for BoundedVecVisitor<T, MAX> {
    type Value = Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "a sequence of at most {MAX} elements")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let hint = seq.size_hint().unwrap_or(0);
      if hint > MAX {
        return Err(serde::de::Error::custom(format!("sequence length {hint} exceeds maximum of {MAX}")));
      }
      let mut out = Vec::with_capacity(hint.min(MAX).min(64));
      while let Some(item) = seq.next_element()? {
        if out.len() >= MAX {
          return Err(serde::de::Error::custom(format!("sequence length exceeds maximum of {MAX}")));
        }
        out.push(item);
      }
      Ok(out)
    }
  }
  d.deserialize_seq(BoundedVecVisitor::<T, MAX>(PhantomData))
}

#[derive(Deserialize)]
struct WireCalendar {
  #[serde(default)]
  excluded_weekdays: u8,
  #[serde(default, deserialize_with = "de_bounded_vec::<_, MAX_CALENDAR_HOLIDAYS, _>")]
  holidays: Vec<i64>,
  #[serde(default, deserialize_with = "de_bounded_vec::<_, MAX_CALENDAR_DAILY_WINDOWS, _>")]
  daily_windows: Vec<(u32, u32)>,
  #[serde(default, deserialize_with = "de_bounded_vec::<_, MAX_CALENDAR_RANGES, _>")]
  ranges_ms: Vec<(i64, i64)>,
  #[serde(default, deserialize_with = "de_bounded_vec::<_, MAX_CALENDAR_CRON_RULES, _>")]
  cron_rules: Vec<CronSchedule>,
  #[cfg(not(feature = "cron-tz"))]
  #[serde(default)]
  utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  #[serde(default)]
  timezone: CronTimeZone,
}

impl<'de> Deserialize<'de> for ExclusionCalendar {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let mut w = WireCalendar::deserialize(d)?;
    let mut cal = Self::new().with_excluded_weekdays_mask(w.excluded_weekdays).map_err(serde::de::Error::custom)?;
    #[cfg(not(feature = "cron-tz"))]
    {
      cal = cal.with_utc_offset_secs(w.utc_offset_secs).map_err(serde::de::Error::custom)?;
    }
    #[cfg(feature = "cron-tz")]
    {
      cal = cal.with_timezone(w.timezone).map_err(serde::de::Error::custom)?;
    }
    w.holidays.sort_unstable();
    w.holidays.dedup();
    cal.holidays = w.holidays;
    let mut daily_windows = Vec::with_capacity(w.daily_windows.len());
    for (s, e) in w.daily_windows {
      push_daily_window(&mut daily_windows, s, e).map_err(serde::de::Error::custom)?;
    }
    normalize_ranges(&mut daily_windows);
    cal.daily_windows = daily_windows;
    for &(s, e) in &w.ranges_ms {
      ensure!(s < e, serde::de::Error::custom(format!("maintenance range [{s}, {e}) must have start_ms < end_ms")));
    }
    normalize_ranges(&mut w.ranges_ms);
    (cal.ranges_ms, cal.cron_rules) = (w.ranges_ms, w.cron_rules);
    cal.validate().map_err(serde::de::Error::custom)?;
    Ok(cal)
  }
}

fn push_daily_window(dst: &mut Vec<(u32, u32)>, start_sec: u32, end_sec: u32) -> Result<(), CalendarError> {
  ensure!(start_sec < SECS_PER_DAY_U32 && end_sec <= SECS_PER_DAY_U32, CalendarError(format!("daily blackout window [{start_sec}, {end_sec}) out of range (0..={SECS_PER_DAY_U32})")));
  ensure!(start_sec != end_sec, CalendarError(format!("daily blackout window [{start_sec}, {end_sec}) cannot be empty")));
  if start_sec < end_sec {
    dst.push((start_sec, end_sec));
  } else {
    dst.push((start_sec, SECS_PER_DAY_U32));
    if end_sec > 0 {
      dst.push((0, end_sec));
    }
  }
  Ok(())
}

fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
  let leap = is_leap_year(year);
  ret_if!(!(1..=12).contains(&month) || day == 0 || day > days_in_month_leap(leap, month), None);
  days_from_year_start_checked(year)?.checked_add(i64::from(CUM_DAYS[usize::from(leap)][usize::from(month - 1)]) + i64::from(day - 1))
}

fn normalize_ranges<T: Ord + Copy>(items: &mut Vec<(T, T)>) {
  items.sort_unstable_by_key(|&(s, e)| (s, e));
  let mut write = 0usize;
  for read in 0..items.len() {
    let cur = items[read];
    if write > 0 && cur.0 <= items[write - 1].1 {
      if cur.1 > items[write - 1].1 {
        items[write - 1].1 = cur.1;
      }
    } else {
      items[write] = cur;
      write += 1;
    }
  }
  items.truncate(write);
}

impl ExclusionCalendar {
  /// Creates an empty exclusion calendar that blocks no timestamps.
  pub fn new() -> Self {
    Self::default()
  }

  /// Returns `true` if this calendar defines no exclusion rules.
  pub fn is_empty(&self) -> bool {
    self.excluded_weekdays == 0 && self.holidays.is_empty() && self.daily_windows.is_empty() && self.ranges_ms.is_empty() && self.cron_rules.is_empty()
  }

  /// Sets the weekday exclusion bitmask (bits `0..=6`, where `0` = Sunday and `6` = Saturday).
  pub fn with_excluded_weekdays_mask(mut self, mask: u8) -> Result<Self, CalendarError> {
    ensure!(mask & !0x7F == 0, CalendarError(format!("invalid weekday bitmask {mask:#x}: only bits 0..=6 are valid")));
    self.excluded_weekdays = mask;
    Ok(self)
  }

  /// Excludes a single weekday (`0` = Sunday .. `6` = Saturday).
  pub fn exclude_weekday(mut self, weekday: u8) -> Result<Self, CalendarError> {
    ensure!(weekday <= 6, CalendarError(format!("weekday {weekday} out of range (0..=6)")));
    self.excluded_weekdays |= 1u8 << weekday;
    Ok(self)
  }

  /// Excludes Saturday (`6`) and Sunday (`0`).
  pub fn exclude_weekends(mut self) -> Self {
    self.excluded_weekdays |= (1u8 << 0) | (1u8 << 6);
    self
  }

  /// Excludes a single local calendar epoch day (days since `1970-01-01`).
  pub fn exclude_epoch_day(mut self, epoch_day: i64) -> Result<Self, CalendarError> {
    match self.holidays.binary_search(&epoch_day) {
      Ok(_) => Ok(self),
      Err(pos) => {
        ensure!(self.holidays.len() < MAX_CALENDAR_HOLIDAYS, CalendarError(format!("holiday count exceeds maximum of {MAX_CALENDAR_HOLIDAYS}")));
        self.holidays.insert(pos, epoch_day);
        Ok(self)
      }
    }
  }

  /// Adds multiple local calendar epoch-day holidays, deduplicating and sorting them.
  pub fn with_holidays(mut self, days: impl IntoIterator<Item = i64>) -> Result<Self, CalendarError> {
    for day in days {
      self.holidays.push(day);
      ensure!(self.holidays.len() <= MAX_CALENDAR_HOLIDAYS * 2, CalendarError(format!("holiday count exceeds maximum of {MAX_CALENDAR_HOLIDAYS}")));
    }
    self.holidays.sort_unstable();
    self.holidays.dedup();
    ensure!(self.holidays.len() <= MAX_CALENDAR_HOLIDAYS, CalendarError(format!("holiday count {} exceeds maximum of {MAX_CALENDAR_HOLIDAYS}", self.holidays.len())));
    Ok(self)
  }

  /// Excludes a Gregorian calendar date (`year`, `month` in `1..=12`, `day` in `1..=31`).
  pub fn exclude_date(self, year: i32, month: u8, day: u8) -> Result<Self, CalendarError> {
    let epoch_day = days_from_civil(i64::from(year), month, day).ok_or_else(|| CalendarError(format!("invalid calendar date {year:04}-{month:02}-{day:02}")))?;
    self.exclude_epoch_day(epoch_day)
  }

  /// Excludes a daily second-of-day blackout window `[start_sec, end_sec)`.
  ///
  /// Midnight-wrapping windows where `start_sec > end_sec` (e.g. `22:00..06:00`) are normalized
  /// into `[start_sec, 86_400)` and `[0, end_sec)` and merged with overlapping windows.
  pub fn exclude_daily_window(mut self, start_sec: u32, end_sec: u32) -> Result<Self, CalendarError> {
    push_daily_window(&mut self.daily_windows, start_sec, end_sec)?;
    normalize_ranges(&mut self.daily_windows);
    ensure!(self.daily_windows.len() <= MAX_CALENDAR_DAILY_WINDOWS, CalendarError(format!("daily window count {} exceeds maximum of {MAX_CALENDAR_DAILY_WINDOWS}", self.daily_windows.len())));
    Ok(self)
  }

  /// Excludes a UTC epoch millisecond maintenance range `[start_ms, end_ms)`, merging overlaps.
  pub fn exclude_range_ms(mut self, start_ms: i64, end_ms: i64) -> Result<Self, CalendarError> {
    ensure!(start_ms < end_ms, CalendarError(format!("maintenance range [{start_ms}, {end_ms}) must have start_ms < end_ms")));
    self.ranges_ms.push((start_ms, end_ms));
    normalize_ranges(&mut self.ranges_ms);
    ensure!(self.ranges_ms.len() <= MAX_CALENDAR_RANGES, CalendarError(format!("maintenance range count {} exceeds maximum of {MAX_CALENDAR_RANGES}", self.ranges_ms.len())));
    Ok(self)
  }

  /// Adds an exclusion [`CronSchedule`] rule whose matching seconds are blocked.
  pub fn exclude_cron(mut self, schedule: CronSchedule) -> Result<Self, CalendarError> {
    ensure!(self.cron_rules.len() < MAX_CALENDAR_CRON_RULES, CalendarError(format!("cron exclusion rule count exceeds maximum of {MAX_CALENDAR_CRON_RULES}")));
    self.cron_rules.push(schedule);
    Ok(self)
  }

  /// Sets a fixed UTC offset in seconds for weekday, holiday, and daily-window evaluation.
  pub fn with_utc_offset_secs(mut self, utc_offset_secs: i32) -> Result<Self, CalendarError> {
    let off = check_utc_offset(utc_offset_secs).map_err(|e| CalendarError(e.to_string()))?;
    #[cfg(not(feature = "cron-tz"))]
    {
      self.utc_offset_secs = off;
    }
    #[cfg(feature = "cron-tz")]
    {
      self.timezone = CronTimeZone::fixed_offset(off).map_err(|e| CalendarError(e.to_string()))?;
    }
    Ok(self)
  }

  /// Sets a [`CronTimeZone`] for weekday, holiday, and daily-window evaluation.
  #[cfg(feature = "cron-tz")]
  pub fn with_timezone(mut self, timezone: CronTimeZone) -> Result<Self, CalendarError> {
    self.timezone = timezone.validate().map_err(|e| CalendarError(e.to_string()))?;
    Ok(self)
  }

  pub const fn excluded_weekdays_mask(&self) -> u8 {
    self.excluded_weekdays
  }

  pub fn holidays(&self) -> &[i64] {
    &self.holidays
  }

  pub fn daily_windows(&self) -> &[(u32, u32)] {
    &self.daily_windows
  }

  pub fn ranges_ms(&self) -> &[(i64, i64)] {
    &self.ranges_ms
  }

  pub fn cron_rules(&self) -> &[CronSchedule] {
    &self.cron_rules
  }

  #[cfg(not(feature = "cron-tz"))]
  pub const fn utc_offset_secs(&self) -> i32 {
    self.utc_offset_secs
  }

  #[cfg(feature = "cron-tz")]
  pub fn utc_offset_secs(&self) -> i32 {
    self.timezone.std_offset_secs()
  }

  #[cfg(feature = "cron-tz")]
  pub const fn timezone(&self) -> &CronTimeZone {
    &self.timezone
  }

  /// Validates all calendar invariants and hard entry limits.
  pub fn validate(&self) -> Result<(), CalendarError> {
    ensure!(self.excluded_weekdays & !0x7F == 0, CalendarError("invalid weekday bitmask".into()));
    ensure!(self.holidays.len() <= MAX_CALENDAR_HOLIDAYS, CalendarError(format!("holiday count {} exceeds maximum of {MAX_CALENDAR_HOLIDAYS}", self.holidays.len())));
    ensure!(self.holidays.windows(2).all(|w| w[0] < w[1]), CalendarError("holidays must be strictly sorted and deduplicated".into()));
    ensure!(self.daily_windows.len() <= MAX_CALENDAR_DAILY_WINDOWS, CalendarError(format!("daily window count {} exceeds maximum of {MAX_CALENDAR_DAILY_WINDOWS}", self.daily_windows.len())));
    ensure!(self.daily_windows.iter().all(|&(s, e)| s < e && e <= SECS_PER_DAY_U32), CalendarError("daily blackout windows must satisfy 0 <= start < end <= 86400".into()));
    ensure!(self.daily_windows.windows(2).all(|w| w[0].1 <= w[1].0), CalendarError("daily blackout windows must be sorted and non-overlapping".into()));
    ensure!(self.ranges_ms.len() <= MAX_CALENDAR_RANGES, CalendarError(format!("maintenance range count {} exceeds maximum of {MAX_CALENDAR_RANGES}", self.ranges_ms.len())));
    ensure!(self.ranges_ms.iter().all(|&(s, e)| s < e), CalendarError("maintenance ranges must satisfy start_ms < end_ms".into()));
    ensure!(self.ranges_ms.windows(2).all(|w| w[0].1 <= w[1].0), CalendarError("maintenance ranges must be sorted and non-overlapping".into()));
    ensure!(self.cron_rules.len() <= MAX_CALENDAR_CRON_RULES, CalendarError(format!("cron exclusion rule count {} exceeds maximum of {MAX_CALENDAR_CRON_RULES}", self.cron_rules.len())));
    #[cfg(not(feature = "cron-tz"))]
    {
      let _ = check_utc_offset(self.utc_offset_secs).map_err(|e| CalendarError(e.to_string()))?;
    }
    #[cfg(feature = "cron-tz")]
    {
      let _ = self.timezone.clone().validate().map_err(|e| CalendarError(e.to_string()))?;
    }
    Ok(())
  }

  #[inline]
  fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    #[cfg(not(feature = "cron-tz"))]
    {
      let _ = utc_secs;
      self.utc_offset_secs
    }
    #[cfg(feature = "cron-tz")]
    {
      self.timezone.offset_at_utc(utc_secs)
    }
  }

  #[inline]
  fn local_to_utc_ms(&self, target_local_ms: i64, hint_off_secs: i32, min_utc_ms: i64) -> Option<i64> {
    let approx = target_local_ms.checked_sub(i64::from(hint_off_secs) * 1_000)?;
    #[cfg(not(feature = "cron-tz"))]
    {
      let _ = min_utc_ms;
      Some(approx)
    }
    #[cfg(feature = "cron-tz")]
    {
      let Some(seg) = self.timezone.segment_at_utc(div_euclid_pos(approx, 1_000)) else {
        return Some(approx);
      };
      let (s0_ms, s1_ms) = (seg.0.saturating_mul(1_000), seg.1.saturating_mul(1_000));
      let (off, prev_off, next_off) = (seg.2, seg.3, seg.4);
      let mut utc = target_local_ms.checked_sub(i64::from(off) * 1_000)?;
      if utc < s0_ms {
        utc = if off > prev_off && target_local_ms >= seg.0.checked_add(i64::from(prev_off))?.checked_mul(1_000)? {
          seg.0.checked_mul(1_000)?
        } else {
          target_local_ms.checked_sub(i64::from(prev_off) * 1_000)?
        };
      } else if utc >= s1_ms {
        utc = if next_off > off && target_local_ms < seg.1.checked_add(i64::from(next_off))?.checked_mul(1_000)? {
          seg.1.checked_mul(1_000)?
        } else {
          target_local_ms.checked_sub(i64::from(next_off) * 1_000)?
        };
      } else if off < prev_off {
        let early = target_local_ms.checked_sub(i64::from(prev_off) * 1_000)?;
        if early < s0_ms && early > min_utc_ms {
          utc = early;
        }
      }
      if utc <= min_utc_ms && next_off < off {
        let late = target_local_ms.checked_sub(i64::from(next_off) * 1_000)?;
        if late >= s1_ms {
          utc = late;
        }
      }
      Some(if utc > min_utc_ms { utc } else { min_utc_ms.saturating_add(1_000) })
    }
  }

  /// Returns `true` if `ts_ms` (UTC epoch milliseconds) is excluded by any rule in this calendar.
  #[inline]
  pub fn is_excluded_ms(&self, ts_ms: i64) -> bool {
    self.exclusion_end_ms(ts_ms).is_some()
  }

  /// If `ts_ms` is excluded, returns `Some(end_ms)` with `end_ms > ts_ms` representing the end
  /// of the blocking interval (or `Some(i64::MAX)` when all timestamps are statically blocked).
  /// Returns `None` if `ts_ms` is allowed.
  pub fn exclusion_end_ms(&self, ts_ms: i64) -> Option<i64> {
    if !self.ranges_ms.is_empty() {
      let idx = self.ranges_ms.partition_point(|&(s, _)| s <= ts_ms);
      if idx > 0 && ts_ms < self.ranges_ms[idx - 1].1 {
        return Some(self.ranges_ms[idx - 1].1);
      }
    }

    let ts_sec = div_euclid_pos(ts_ms, 1_000);
    if self.excluded_weekdays != 0 || !self.holidays.is_empty() || !self.daily_windows.is_empty() {
      let off_secs = self.offset_at_utc(ts_sec);
      let local_ms = ts_ms.checked_add(i64::from(off_secs) * 1_000)?;
      let local_day = div_euclid_pos(local_ms, MS_PER_DAY);

      if self.excluded_weekdays != 0 {
        let dow = dow_from_days(local_day);
        if (self.excluded_weekdays & (1u8 << dow)) != 0 {
          let allowed = !self.excluded_weekdays & 0x7F;
          ret_if!(allowed == 0, Some(i64::MAX));
          let delta_days = i64::from(((u32::from(allowed) | (u32::from(allowed) << 7)) >> (dow + 1)).trailing_zeros()) + 1;
          let target_local_ms = local_day.checked_add(delta_days)?.checked_mul(MS_PER_DAY)?;
          return self.local_to_utc_ms(target_local_ms, off_secs, ts_ms);
        }
      }

      if !self.holidays.is_empty()
        && let Ok(idx) = self.holidays.binary_search(&local_day)
      {
        // Skip the entire contiguous holiday run in O(log N) using invariant `holidays[i] - i == base`.
        let base = local_day.wrapping_sub(idx as i64);
        let (mut lo, mut hi) = (idx, self.holidays.len());
        while lo < hi {
          let mid = lo + (hi - lo) / 2;
          if self.holidays[mid].wrapping_sub(mid as i64) == base {
            lo = mid + 1;
          } else {
            hi = mid;
          }
        }
        let end_day = self.holidays[lo - 1].checked_add(1)?;
        let target_local_ms = end_day.checked_mul(MS_PER_DAY)?;
        return self.local_to_utc_ms(target_local_ms, off_secs, ts_ms);
      }

      if !self.daily_windows.is_empty() {
        let local_sod_sec = ((local_ms - local_day * MS_PER_DAY) / 1_000) as u32;
        let idx = self.daily_windows.partition_point(|&(s, _)| s <= local_sod_sec);
        if idx > 0 && local_sod_sec < self.daily_windows[idx - 1].1 {
          let win_end = self.daily_windows[idx - 1].1;
          ret_if!(win_end == SECS_PER_DAY_U32 && self.daily_windows[0] == (0, SECS_PER_DAY_U32), Some(i64::MAX));
          let target_local_ms = local_day.checked_mul(MS_PER_DAY)?.checked_add(i64::from(win_end) * 1_000)?;
          return self.local_to_utc_ms(target_local_ms, off_secs, ts_ms);
        }
      }
    }

    for rule in &self.cron_rules {
      if let Some(prev_sec) = ts_sec.checked_sub(1)
        && rule.next_utc_secs_after(prev_sec) == Some(ts_sec)
      {
        return ts_sec.checked_add(1)?.checked_mul(1_000);
      }
    }

    None
  }

  fn skip_excluded_loop(&self, end_at_ms: Option<i64>, mut cand: i64, mut advance: impl FnMut(i64, i64) -> Option<i64>) -> Option<i64> {
    for _ in 0..=MAX_CALENDAR_SKIP_ITERATIONS {
      ret_if!(end_at_ms.is_some_and(|e| cand > e), None);
      match self.exclusion_end_ms(cand) {
        None => return Some(cand),
        Some(i64::MAX) => return None,
        Some(excl_end) if excl_end > cand => {
          ret_if!(end_at_ms.is_some_and(|e| excl_end > e), None);
          cand = advance(cand, excl_end)?;
        }
        Some(_) => return None,
      }
    }
    None
  }

  /// Advances `start_ms` past any blocking rules in bounded iterations, returning the earliest
  /// non-excluded timestamp `>= start_ms` (and `<= end_at_ms` if provided).
  pub fn next_allowed_ms(&self, cur_ms: i64, end_at_ms: Option<i64>) -> Option<i64> {
    self.skip_excluded_loop(end_at_ms, cur_ms, |_, next| Some(next))
  }

  /// Advances a periodic candidate `cand_ms` by whole multiples of `period_ms` past any blocking
  /// rules in bounded iterations, returning the earliest non-excluded tick `<= end_at_ms`.
  pub fn next_allowed_every_ms(&self, cand_ms: i64, period_ms: i64, end_at_ms: Option<i64>) -> Option<i64> {
    ret_if!(period_ms <= 0, None);
    self.skip_excluded_loop(end_at_ms, cand_ms, |cur, excl_end| {
      let steps = (excl_end.checked_sub(cur)? - 1) / period_ms + 1;
      cur.checked_add(steps.checked_mul(period_ms)?)
    })
  }

  /// Computes the next non-excluded cron fire timestamp strictly after `cursor_ms` (and `<= end_at_ms`)
  /// using bounded skip-jumping past blocking ranges, windows, and excluded days.
  pub fn next_allowed_cron_ms(&self, schedule: &CronSchedule, cursor_ms: i64, end_at_ms: Option<i64>) -> Option<i64> {
    let first = schedule.next_utc_millis_after(cursor_ms)?;
    self.skip_excluded_loop(end_at_ms, first, |_, excl_end| schedule.next_utc_millis_after(excl_end.saturating_sub(1)))
  }

  /// Returns the earliest timestamp in `(ts_ms, limit_ms]` at which an exclusion begins,
  /// used to clamp jitter so a valid fire time is never pushed into an excluded window.
  pub fn next_exclusion_start_after(&self, ts_ms: i64, limit_ms: i64) -> Option<i64> {
    ret_if!(limit_ms <= ts_ms || self.is_empty(), None);
    let mut earliest: Option<i64> = None;
    let mut consider = |cand: i64| {
      if cand > ts_ms && cand <= limit_ms {
        earliest = Some(earliest.map_or(cand, |cur| cur.min(cand)));
      }
    };

    if !self.ranges_ms.is_empty() {
      let idx = self.ranges_ms.partition_point(|&(s, _)| s <= ts_ms);
      if let Some(&(s, _)) = self.ranges_ms.get(idx) {
        consider(s);
      }
    }

    let ts_sec = div_euclid_pos(ts_ms, 1_000);
    if self.excluded_weekdays != 0 || !self.holidays.is_empty() || !self.daily_windows.is_empty() {
      #[cfg(feature = "cron-tz")]
      let seg = self.timezone.segment_at_utc(ts_sec);
      #[cfg(feature = "cron-tz")]
      let off_secs = seg.map_or_else(|| self.offset_at_utc(ts_sec), |s| s.2);
      #[cfg(not(feature = "cron-tz"))]
      let off_secs = self.offset_at_utc(ts_sec);
      if let Some(local_ms) = ts_ms.checked_add(i64::from(off_secs) * 1_000) {
        let local_day = div_euclid_pos(local_ms, MS_PER_DAY);
        let local_sod_sec = ((local_ms - local_day * MS_PER_DAY) / 1_000) as u32;

        if !self.daily_windows.is_empty() {
          let idx = self.daily_windows.partition_point(|&(s, _)| s <= local_sod_sec);
          if let Some(&(s, _)) = self.daily_windows.get(idx)
            && let Some(local_target) = local_day.checked_mul(MS_PER_DAY).and_then(|d| d.checked_add(i64::from(s) * 1_000))
            && let Some(utc) = self.local_to_utc_ms(local_target, off_secs, ts_ms)
          {
            consider(utc);
          } else if let Some(&(s, _)) = self.daily_windows.first()
            && let Some(local_target) = local_day.checked_add(1).and_then(|d| d.checked_mul(MS_PER_DAY)).and_then(|d| d.checked_add(i64::from(s) * 1_000))
            && let Some(utc) = self.local_to_utc_ms(local_target, off_secs, ts_ms)
          {
            consider(utc);
          }
        }

        if self.excluded_weekdays != 0 {
          let dow = dow_from_days(local_day);
          let excl = self.excluded_weekdays & 0x7F;
          let delta_days = i64::from(((u32::from(excl) | (u32::from(excl) << 7)) >> (dow + 1)).trailing_zeros()) + 1;
          if let Some(local_target) = local_day.checked_add(delta_days).and_then(|d| d.checked_mul(MS_PER_DAY))
            && let Some(utc) = self.local_to_utc_ms(local_target, off_secs, ts_ms)
          {
            consider(utc);
          }
        }

        if !self.holidays.is_empty() {
          let idx = self.holidays.partition_point(|&d| d <= local_day);
          if let Some(&hday) = self.holidays.get(idx)
            && let Some(local_target) = hday.checked_mul(MS_PER_DAY)
            && let Some(utc) = self.local_to_utc_ms(local_target, off_secs, ts_ms)
          {
            consider(utc);
          }
        }
      }

      #[cfg(feature = "cron-tz")]
      if let Some(seg) = seg
        && seg.4 < seg.2
        && let Some(s1_ms) = seg.1.checked_mul(1_000)
        && s1_ms > ts_ms
        && s1_ms <= limit_ms
        && let Some(post_local_ms) = s1_ms.checked_add(i64::from(seg.4) * 1_000)
      {
        let post_day = div_euclid_pos(post_local_ms, MS_PER_DAY);
        let post_sod_sec = ((post_local_ms - post_day * MS_PER_DAY) / 1_000) as u32;
        let post_day_excluded =
          (self.excluded_weekdays != 0 && (self.excluded_weekdays & (1u8 << dow_from_days(post_day))) != 0) || (!self.holidays.is_empty() && self.holidays.binary_search(&post_day).is_ok());
        if post_day_excluded {
          consider(s1_ms);
        } else if !self.daily_windows.is_empty() {
          let idx = self.daily_windows.partition_point(|&(s, _)| s <= post_sod_sec);
          if idx > 0 && post_sod_sec < self.daily_windows[idx - 1].1 {
            consider(s1_ms);
          } else {
            let min_utc = s1_ms.saturating_sub(1);
            if let Some(&(s, _)) = self.daily_windows.get(idx)
              && let Some(local_target) = post_day.checked_mul(MS_PER_DAY).and_then(|d| d.checked_add(i64::from(s) * 1_000))
              && let Some(utc) = self.local_to_utc_ms(local_target, seg.4, min_utc)
            {
              consider(utc);
            } else if let Some(&(s, _)) = self.daily_windows.first()
              && let Some(local_target) = post_day.checked_add(1).and_then(|d| d.checked_mul(MS_PER_DAY)).and_then(|d| d.checked_add(i64::from(s) * 1_000))
              && let Some(utc) = self.local_to_utc_ms(local_target, seg.4, min_utc)
            {
              consider(utc);
            }
          }
        }
      }
    }

    for rule in &self.cron_rules {
      if let Some(next_ms) = rule.next_utc_millis_after(ts_ms) {
        consider(next_ms);
      }
    }

    earliest
  }
}
