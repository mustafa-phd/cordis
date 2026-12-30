//! Compact, zero-dependency, WASM-compatible exclusion calendars for `cordis-timer`.
mod eval;

use crate::cron::{CUM_DAYS, CronSchedule, SECS_PER_DAY, check_utc_offset, days_from_year_start_checked, days_in_month_leap, de_bounded_vec, is_leap_year};
#[cfg(feature = "cron-tz")]
use crate::tz::CronTimeZone;
use serde::{Deserialize, Deserializer, Serialize};

pub(super) const MS_PER_DAY: i64 = SECS_PER_DAY * 1_000;
pub(super) const SECS_PER_DAY_U32: u32 = SECS_PER_DAY as u32;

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

define_string_error!(
  /// Error returned when constructing, validating, or deserializing an [`ExclusionCalendar`].
  pub struct CalendarError;
);

/// Immutable exclusion calendar supporting O(1) weekday bitmasks, O(log N) holiday lists,
/// daily second-of-day blackout windows, millisecond maintenance ranges, and exclusion cron rules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ExclusionCalendar {
  pub(super) excluded_weekdays: u8,
  pub(super) holidays: Vec<i64>,
  pub(super) daily_windows: Vec<(u32, u32)>,
  pub(super) ranges_ms: Vec<(i64, i64)>,
  pub(super) cron_rules: Vec<CronSchedule>,
  #[cfg(not(feature = "cron-tz"))]
  pub(super) utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  pub(super) timezone: CronTimeZone,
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
}
