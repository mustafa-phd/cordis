//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

use std::{fmt, str::FromStr};

use cordis_core::civil_from_days;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const SECS_PER_DAY: i64 = 86_400;
#[cfg(feature = "cron-tz")]
const MAX_TRANSITION_TIME_SECS: i32 = 167 * 3600 + 59 * 60 + 59;
#[cfg(feature = "cron-tz")]
const DEFAULT_TRANSITION_TIME_SECS: i32 = 2 * 3600;
#[cfg(feature = "cron-tz")]
const MAX_DST_SEGMENT_STEPS: usize = 128;
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;
pub const MAX_CRON_EXPR_BYTES: usize = 1024;
pub const MAX_CRON_FIELD_SEGMENTS: usize = 64;
#[cfg(feature = "cron-tz")]
pub const MAX_TIMEZONE_BYTES: usize = 128;
const MAX_CRON_ERROR_BYTES: usize = 4096;
const DOM_WILD: u8 = 1;
const DOW_WILD: u8 = 2;
const DOM_LW: u8 = 4;
const ALL_DAYS_WILD: u8 = DOM_WILD | DOW_WILD;
const FLAG_ALL_WILD: u8 = 8;
const FLAG_DOW_ONLY: u8 = 16;
const FLAG_DOM_SIMPLE: u8 = 32;
const FLAG_EVERY_SEC: u8 = 64;
const FLAG_SINGLE_TOD: u8 = 128;
const ALL_MONTHS_MASK: u16 = 0x1FFE; // bits 1..=12
const MONTHS_31_MASK: u16 = 0x15AA; // Jan, Mar, May, Jul, Aug, Oct, Dec
const ALL_60_MASK: u64 = (1u64 << 60) - 1;
const ALL_24_MASK: u32 = (1u32 << 24) - 1;
const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const CUM_DAYS: [[u16; 12]; 2] = [[0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334], [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335]];
const STEP_60_MASKS: [u64; 61] = {
  let mut tbl = [0u64; 61];
  let mut step = 1usize;
  while step <= 60 {
    let mut m = 0u64;
    let mut v = 0usize;
    while v < 60 {
      m |= 1u64 << v;
      v += step;
    }
    tbl[step] = m;
    step += 1;
  }
  tbl
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldKind {
  Second,
  Minute,
  Hour,
  Dom,
  Month,
  Dow,
}

impl FieldKind {
  const fn name(self) -> &'static str {
    match self {
      Self::Second => "second",
      Self::Minute => "minute",
      Self::Hour => "hour",
      Self::Dom => "day-of-month",
      Self::Month => "month",
      Self::Dow => "day-of-week",
    }
  }
}

fn de_bounded_string<'de, const MAX: usize, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  let s = String::deserialize(d)?;
  if s.len() > MAX {
    return Err(serde::de::Error::custom(format!("string length {} exceeds maximum of {MAX} bytes", s.len())));
  }
  Ok(s)
}

fn check_utc_offset(off: i32) -> Result<i32, CronError> {
  (MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&off).then_some(off).ok_or_else(|| CronError(format!("UTC offset {off}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CronError(String);
impl<'de> Deserialize<'de> for CronError {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de_bounded_string::<MAX_CRON_ERROR_BYTES, D>(d).map(Self)
  }
}
impl fmt::Display for CronError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for CronError {}

#[cfg(feature = "cron-tz")]
mod tz {
  use super::*;

  /// Policy for local wall-clock times skipped during a spring-forward DST gap.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  pub enum DstGapPolicy {
    /// Fire at the first valid instant immediately after the gap (the transition instant).
    #[default]
    ShiftForward,
    /// Skip occurrences that fall inside the non-existent gap.
    Skip,
  }

  /// Policy for local wall-clock times repeated during a fall-back DST fold.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  pub enum DstFoldPolicy {
    /// Fire only on the first (pre-transition) occurrence of the ambiguous local time.
    #[default]
    First,
    /// Fire only on the second (post-transition) occurrence of the ambiguous local time.
    Second,
    /// Fire on both occurrences of the ambiguous local time.
    Both,
  }

  /// Combined DST transition policy for spring-forward gaps and fall-back folds.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  pub struct DstPolicy {
    pub gap: DstGapPolicy,
    pub fold: DstFoldPolicy,
  }
  impl DstPolicy {
    pub const fn new(gap: DstGapPolicy, fold: DstFoldPolicy) -> Self {
      Self { gap, fold }
    }
    pub const fn with_gap(mut self, gap: DstGapPolicy) -> Self {
      self.gap = gap;
      self
    }
    pub const fn with_fold(mut self, fold: DstFoldPolicy) -> Self {
      self.fold = fold;
      self
    }
  }

  /// Annual DST transition rule following POSIX TZ semantics.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
  pub enum DstTransition {
    /// `Mm.w.d[/time]`: `month` in `1..=12`, `week` in `1..=5` (`5` = last), `weekday` in `0..=6` (`0` = Sun).
    MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 },
    /// `Jn[/time]`: 1-based Julian day `1..=365` ignoring Feb 29 (day 60 is always Mar 1).
    Julian1 { day: u16, time_secs: i32 },
    /// `n[/time]`: 0-based Julian day `0..=365` counting Feb 29 in leap years (`0` is Jan 1).
    Julian0 { day: u16, time_secs: i32 },
  }

  #[derive(Deserialize)]
  enum WireDstTransition {
    MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 },
    Julian1 { day: u16, time_secs: i32 },
    Julian0 { day: u16, time_secs: i32 },
  }

  impl DstTransition {
    fn validate(self) -> Result<Self, CronError> {
      let time_secs = match self {
        Self::MonthWeekDay { month, week, weekday, time_secs } => {
          if !(1..=12).contains(&month) {
            return Err(CronError(format!("DST transition month {month} out of range (1..=12)")));
          }
          if !(1..=5).contains(&week) {
            return Err(CronError(format!("DST transition week {week} out of range (1..=5)")));
          }
          if weekday > 6 {
            return Err(CronError(format!("DST transition weekday {weekday} out of range (0..=6)")));
          }
          time_secs
        }
        Self::Julian1 { day, time_secs } => {
          if !(1..=365).contains(&day) {
            return Err(CronError(format!("DST transition Julian day J{day} out of range (1..=365)")));
          }
          time_secs
        }
        Self::Julian0 { day, time_secs } => {
          if day > 365 {
            return Err(CronError(format!("DST transition zero-based Julian day {day} out of range (0..=365)")));
          }
          time_secs
        }
      };
      if !(-MAX_TRANSITION_TIME_SECS..=MAX_TRANSITION_TIME_SECS).contains(&time_secs) {
        return Err(CronError(format!("DST transition time {time_secs}s out of range")));
      }
      Ok(self)
    }

    #[inline]
    const fn time_secs(self) -> i32 {
      match self {
        Self::MonthWeekDay { time_secs, .. } | Self::Julian1 { time_secs, .. } | Self::Julian0 { time_secs, .. } => time_secs,
      }
    }

    #[inline]
    fn utc_secs_in_year_with_start(self, year_start: i64, leap: bool, before_offset_secs: i32) -> Option<i64> {
      let (days, time_secs) = match self {
        Self::MonthWeekDay { month, week, weekday, time_secs } => {
          let month_start = year_start.checked_add(i64::from(CUM_DAYS[usize::from(leap)][usize::from(month - 1)]))?;
          let dim = days_in_month_leap(leap, month);
          let first_dow = dow_from_days(month_start);
          let first_occ = 1 + (weekday + 7 - first_dow) % 7;
          let day = if week == 5 { first_occ + ((dim - first_occ) / 7) * 7 } else { first_occ + (week - 1) * 7 };
          (month_start.checked_add(i64::from(day - 1))?, time_secs)
        }
        Self::Julian1 { day, time_secs } => {
          let leap_adj = i64::from(leap && day >= 60);
          (year_start.checked_add(i64::from(day - 1) + leap_adj)?, time_secs)
        }
        Self::Julian0 { day, time_secs } => (year_start.checked_add(i64::from(day))?, time_secs),
      };
      days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(time_secs))?.checked_sub(i64::from(before_offset_secs))
    }
  }

  impl<'de> Deserialize<'de> for DstTransition {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let t = match WireDstTransition::deserialize(d)? {
        WireDstTransition::MonthWeekDay { month, week, weekday, time_secs } => Self::MonthWeekDay { month, week, weekday, time_secs },
        WireDstTransition::Julian1 { day, time_secs } => Self::Julian1 { day, time_secs },
        WireDstTransition::Julian0 { day, time_secs } => Self::Julian0 { day, time_secs },
      };
      t.validate().map_err(serde::de::Error::custom)
    }
  }

  /// Structured annual DST rule with standard/DST UTC offsets and start/end transition rules.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
  pub struct DstRule {
    std_offset_secs: i32,
    dst_offset_secs: i32,
    start: DstTransition,
    end: DstTransition,
  }

  #[derive(Deserialize)]
  struct WireDstRule {
    std_offset_secs: i32,
    dst_offset_secs: i32,
    start: DstTransition,
    end: DstTransition,
  }

  #[derive(Clone, Copy)]
  pub(super) struct OffsetSegment {
    pub(super) start_utc: i64,
    pub(super) end_utc: i64,
    pub(super) offset: i32,
    pub(super) prev_offset: i32,
    pub(super) next_offset: i32,
  }

  impl DstRule {
    pub fn new(std_offset_secs: i32, dst_offset_secs: i32, start: DstTransition, end: DstTransition) -> Result<Self, CronError> {
      let std_offset_secs = check_utc_offset(std_offset_secs)?;
      let dst_offset_secs = check_utc_offset(dst_offset_secs)?;
      if std_offset_secs == dst_offset_secs {
        return Err(CronError("DST offset must differ from standard offset".into()));
      }
      let start = start.validate()?;
      let end = end.validate()?;
      if start == end {
        return Err(CronError("DST start and end transitions cannot be identical".into()));
      }
      Ok(Self { std_offset_secs, dst_offset_secs, start, end })
    }

    pub const fn std_offset_secs(&self) -> i32 {
      self.std_offset_secs
    }

    pub const fn dst_offset_secs(&self) -> i32 {
      self.dst_offset_secs
    }

    pub const fn start(&self) -> DstTransition {
      self.start
    }

    pub const fn end(&self) -> DstTransition {
      self.end
    }

    #[inline]
    pub(super) fn max_offset_secs(self) -> i32 {
      self.std_offset_secs.max(self.dst_offset_secs)
    }

    /// Returns the UTC offset in seconds active at `utc_secs`.
    pub fn offset_at_utc(&self, utc_secs: i64) -> i32 {
      self.segment_at_utc(utc_secs).map_or(self.std_offset_secs, |seg| seg.offset)
    }

    #[inline]
    pub(super) fn segment_at_utc(self, utc_secs: i64) -> Option<OffsetSegment> {
      let days = if utc_secs >= 0 { (utc_secs as u64 / SECS_PER_DAY as u64) as i64 } else { utc_secs.div_euclid(SECS_PER_DAY) };
      let (year, mon, day) = civil_from_days(days);
      let leap = is_leap_year(year);
      let year_start = days - i64::from(CUM_DAYS[usize::from(leap)][usize::from(mon - 1)]) - i64::from(day - 1);
      let s0 = self.start.utc_secs_in_year_with_start(year_start, leap, self.std_offset_secs)?;
      let e0 = self.end.utc_secs_in_year_with_start(year_start, leap, self.dst_offset_secs)?;
      let normal_times = (0..SECS_PER_DAY as i32).contains(&self.start.time_secs()) && (0..SECS_PER_DAY as i32).contains(&self.end.time_secs());
      if normal_times
        && s0 != e0
        && let Some(year_start_secs) = year_start.checked_mul(SECS_PER_DAY)
        && let Some(year_end_secs) = year_start.checked_add(365 + i64::from(leap)).and_then(|d| d.checked_mul(SECS_PER_DAY))
      {
        let (t_early, off_before, off_mid, t_late, off_after, early_is_start) =
          if s0 < e0 { (s0, self.std_offset_secs, self.dst_offset_secs, e0, self.std_offset_secs, true) } else { (e0, self.dst_offset_secs, self.std_offset_secs, s0, self.dst_offset_secs, false) };
        if t_early >= year_start_secs.saturating_add(2 * SECS_PER_DAY) && t_late <= year_end_secs.saturating_sub(2 * SECS_PER_DAY) {
          if utc_secs >= t_early && utc_secs < t_late {
            return Some(OffsetSegment { start_utc: t_early, end_utc: t_late, offset: off_mid, prev_offset: off_before, next_offset: off_after });
          }
          if utc_secs < t_early {
            let y_prev = year.checked_sub(1)?;
            let leap_prev = is_leap_year(y_prev);
            let y_prev_start = year_start.checked_sub(365 + i64::from(leap_prev))?;
            let prev_t = if early_is_start {
              self.end.utc_secs_in_year_with_start(y_prev_start, leap_prev, self.dst_offset_secs)?
            } else {
              self.start.utc_secs_in_year_with_start(y_prev_start, leap_prev, self.std_offset_secs)?
            };
            return Some(OffsetSegment { start_utc: prev_t, end_utc: t_early, offset: off_before, prev_offset: off_mid, next_offset: off_mid });
          }
          let y_next = year.checked_add(1)?;
          let leap_next = is_leap_year(y_next);
          let y_next_start = year_start.checked_add(365 + i64::from(leap))?;
          let next_t = if early_is_start {
            self.start.utc_secs_in_year_with_start(y_next_start, leap_next, self.std_offset_secs)?
          } else {
            self.end.utc_secs_in_year_with_start(y_next_start, leap_next, self.dst_offset_secs)?
          };
          return Some(OffsetSegment { start_utc: t_late, end_utc: next_t, offset: off_after, prev_offset: off_mid, next_offset: off_mid });
        }
      }
      self.segment_at_utc_slow(year, year_start, leap, s0, e0, utc_secs)
    }

    #[cold]
    fn segment_at_utc_slow(self, year: i64, year_start: i64, leap: bool, s0: i64, e0: i64, utc_secs: i64) -> Option<OffsetSegment> {
      let y_prev = year.checked_sub(1)?;
      let y_next = year.checked_add(1)?;
      let leap_prev = is_leap_year(y_prev);
      let leap_next = is_leap_year(y_next);
      let y_prev_start = year_start.checked_sub(365 + i64::from(leap_prev))?;
      let y_next_start = year_start.checked_add(365 + i64::from(leap))?;
      // Each entry: (transition_utc, offset_before, offset_after)
      let mut tr = [
        (self.start.utc_secs_in_year_with_start(y_prev_start, leap_prev, self.std_offset_secs)?, self.std_offset_secs, self.dst_offset_secs),
        (self.end.utc_secs_in_year_with_start(y_prev_start, leap_prev, self.dst_offset_secs)?, self.dst_offset_secs, self.std_offset_secs),
        (s0, self.std_offset_secs, self.dst_offset_secs),
        (e0, self.dst_offset_secs, self.std_offset_secs),
        (self.start.utc_secs_in_year_with_start(y_next_start, leap_next, self.std_offset_secs)?, self.std_offset_secs, self.dst_offset_secs),
        (self.end.utc_secs_in_year_with_start(y_next_start, leap_next, self.dst_offset_secs)?, self.dst_offset_secs, self.std_offset_secs),
      ];
      tr.sort_unstable_by_key(|&(t, _, _)| t);
      for i in 0..tr.len() - 1 {
        let (t0, prev_off, off) = tr[i];
        let (t1, _, next_off) = tr[i + 1];
        if t0 < t1 && utc_secs >= t0 && utc_secs < t1 {
          return Some(OffsetSegment { start_utc: t0, end_utc: t1, offset: off, prev_offset: prev_off, next_offset: next_off });
        }
      }
      None
    }
  }

  impl<'de> Deserialize<'de> for DstRule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let w = WireDstRule::deserialize(d)?;
      Self::new(w.std_offset_secs, w.dst_offset_secs, w.start, w.end).map_err(serde::de::Error::custom)
    }
  }

  /// Timezone specification for [`CronSchedule`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
  pub enum CronTimeZone {
    /// Coordinated Universal Time (UTC+0, zero-overhead fast path).
    #[default]
    Utc,
    /// Fixed UTC offset in seconds within `MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS`.
    FixedOffset(i32),
    /// Annual DST rule evaluated analytically without external tzdb dependencies.
    Dst(DstRule),
  }

  #[derive(Deserialize)]
  enum WireCronTimeZone {
    Utc,
    FixedOffset(i32),
    Dst(DstRule),
  }

  impl CronTimeZone {
    /// Parses a built-in IANA zone name (e.g. `"America/New_York"`, `"Australia/Lord_Howe"`)
    /// or a POSIX TZ string (e.g. `"EST5EDT,M3.2.0,M11.1.0"`, `"CET-1CEST,M3.5.0,M10.5.0/3"`).
    pub fn parse(tz: &str) -> Result<Self, CronError> {
      if tz.is_empty() {
        return Err(CronError("timezone string is empty".into()));
      }
      if tz.len() > MAX_TIMEZONE_BYTES {
        return Err(CronError(format!("timezone length {} exceeds maximum of {MAX_TIMEZONE_BYTES} bytes", tz.len())));
      }
      if tz.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(CronError(format!("invalid whitespace or control character in timezone '{tz}'")));
      }
      if let Some(resolved) = lookup_iana_zone(tz) {
        return Ok(resolved);
      }
      parse_posix_tz(tz)
    }

    /// Creates a validated fixed-offset timezone (returns [`Self::Utc`] when `utc_offset_secs == 0`).
    pub fn fixed_offset(utc_offset_secs: i32) -> Result<Self, CronError> {
      let off = check_utc_offset(utc_offset_secs)?;
      Ok(if off == 0 { Self::Utc } else { Self::FixedOffset(off) })
    }

    /// Wraps a validated [`DstRule`].
    pub const fn dst(rule: DstRule) -> Self {
      Self::Dst(rule)
    }

    /// Validates and normalizes `self` (`FixedOffset(0)` -> `Utc`).
    pub fn validate(self) -> Result<Self, CronError> {
      match self {
        Self::Utc => Ok(Self::Utc),
        Self::FixedOffset(off) => Self::fixed_offset(off),
        Self::Dst(rule) => DstRule::new(rule.std_offset_secs, rule.dst_offset_secs, rule.start, rule.end).map(Self::Dst),
      }
    }

    /// Returns the standard (non-DST) UTC offset in seconds.
    pub const fn std_offset_secs(&self) -> i32 {
      match self {
        Self::Utc => 0,
        Self::FixedOffset(off) => *off,
        Self::Dst(rule) => rule.std_offset_secs,
      }
    }

    /// Returns the UTC offset in seconds active at `utc_secs`.
    pub fn offset_at_utc(&self, utc_secs: i64) -> i32 {
      match self {
        Self::Utc => 0,
        Self::FixedOffset(off) => *off,
        Self::Dst(rule) => rule.offset_at_utc(utc_secs),
      }
    }
  }

  impl FromStr for CronTimeZone {
    type Err = CronError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
      Self::parse(s)
    }
  }

  impl<'de> Deserialize<'de> for CronTimeZone {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let tz = match WireCronTimeZone::deserialize(d)? {
        WireCronTimeZone::Utc => Self::Utc,
        WireCronTimeZone::FixedOffset(off) => Self::FixedOffset(off),
        WireCronTimeZone::Dst(rule) => Self::Dst(rule),
      };
      tz.validate().map_err(serde::de::Error::custom)
    }
  }

  const fn mwd(month: u8, week: u8, weekday: u8, hour: i32, min: i32) -> DstTransition {
    DstTransition::MonthWeekDay { month, week, weekday, time_secs: hour * 3600 + min * 60 }
  }

  const fn dst_rule_const(std_offset_secs: i32, dst_offset_secs: i32, start: DstTransition, end: DstTransition) -> CronTimeZone {
    CronTimeZone::Dst(DstRule { std_offset_secs, dst_offset_secs, start, end })
  }

  fn lookup_iana_zone(name: &str) -> Option<CronTimeZone> {
    // North America: 2nd Sun Mar 02:00 -> 1st Sun Nov 02:00
    const NA_START: DstTransition = mwd(3, 2, 0, 2, 0);
    const NA_END: DstTransition = mwd(11, 1, 0, 2, 0);
    // Europe (WET/GMT): last Sun Mar 01:00 -> last Sun Oct 02:00
    const EU_WET_START: DstTransition = mwd(3, 5, 0, 1, 0);
    const EU_WET_END: DstTransition = mwd(10, 5, 0, 2, 0);
    // Europe (CET): last Sun Mar 02:00 -> last Sun Oct 03:00
    const EU_CET_START: DstTransition = mwd(3, 5, 0, 2, 0);
    const EU_CET_END: DstTransition = mwd(10, 5, 0, 3, 0);
    // Europe (EET): last Sun Mar 03:00 -> last Sun Oct 04:00
    const EU_EET_START: DstTransition = mwd(3, 5, 0, 3, 0);
    const EU_EET_END: DstTransition = mwd(10, 5, 0, 4, 0);
    // Australia (AEST/ACST): 1st Sun Oct 02:00 -> 1st Sun Apr 03:00
    const AU_START: DstTransition = mwd(10, 1, 0, 2, 0);
    const AU_END: DstTransition = mwd(4, 1, 0, 3, 0);
    // New Zealand: last Sun Sep 02:00 -> 1st Sun Apr 03:00
    const NZ_START: DstTransition = mwd(9, 5, 0, 2, 0);
    const NZ_END: DstTransition = mwd(4, 1, 0, 3, 0);

    let tz = match name {
      "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z" => CronTimeZone::Utc,
      // Fixed-offset IANA zones
      "Pacific/Honolulu" => CronTimeZone::FixedOffset(-10 * 3600),
      "America/Phoenix" => CronTimeZone::FixedOffset(-7 * 3600),
      "America/Sao_Paulo" | "America/Argentina/Buenos_Aires" => CronTimeZone::FixedOffset(-3 * 3600),
      "Africa/Johannesburg" => CronTimeZone::FixedOffset(2 * 3600),
      "Europe/Moscow" | "Europe/Istanbul" => CronTimeZone::FixedOffset(3 * 3600),
      "Asia/Dubai" => CronTimeZone::FixedOffset(4 * 3600),
      "Asia/Kolkata" | "Asia/Calcutta" => CronTimeZone::FixedOffset(5 * 3600 + 1800),
      "Asia/Kathmandu" => CronTimeZone::FixedOffset(5 * 3600 + 2700),
      "Asia/Bangkok" | "Asia/Jakarta" => CronTimeZone::FixedOffset(7 * 3600),
      "Asia/Shanghai" | "Asia/Hong_Kong" | "Asia/Singapore" | "Asia/Taipei" | "Australia/Perth" => CronTimeZone::FixedOffset(8 * 3600),
      "Asia/Tokyo" | "Asia/Seoul" => CronTimeZone::FixedOffset(9 * 3600),
      "Australia/Darwin" => CronTimeZone::FixedOffset(9 * 3600 + 1800),
      "Australia/Brisbane" => CronTimeZone::FixedOffset(10 * 3600),
      // North America DST
      "America/Anchorage" => dst_rule_const(-9 * 3600, -8 * 3600, NA_START, NA_END),
      "America/Los_Angeles" | "America/Vancouver" => dst_rule_const(-8 * 3600, -7 * 3600, NA_START, NA_END),
      "America/Denver" | "America/Edmonton" => dst_rule_const(-7 * 3600, -6 * 3600, NA_START, NA_END),
      "America/Chicago" | "America/Winnipeg" => dst_rule_const(-6 * 3600, -5 * 3600, NA_START, NA_END),
      "America/New_York" | "America/Toronto" | "America/Detroit" => dst_rule_const(-5 * 3600, -4 * 3600, NA_START, NA_END),
      "America/Halifax" => dst_rule_const(-4 * 3600, -3 * 3600, NA_START, NA_END),
      "America/St_Johns" => dst_rule_const(-(3 * 3600 + 1800), -(2 * 3600 + 1800), NA_START, NA_END),
      // Europe DST
      "Europe/London" | "Europe/Lisbon" => dst_rule_const(0, 3600, EU_WET_START, EU_WET_END),
      "Europe/Dublin" => dst_rule_const(3600, 0, mwd(10, 5, 0, 2, 0), mwd(3, 5, 0, 1, 0)),
      "Europe/Berlin" | "Europe/Paris" | "Europe/Amsterdam" | "Europe/Brussels" | "Europe/Madrid" | "Europe/Rome" | "Europe/Vienna" | "Europe/Zurich" | "Europe/Stockholm" | "Europe/Warsaw"
      | "Europe/Prague" => dst_rule_const(3600, 2 * 3600, EU_CET_START, EU_CET_END),
      "Europe/Athens" | "Europe/Helsinki" | "Europe/Bucharest" | "Europe/Sofia" | "Europe/Kyiv" => dst_rule_const(2 * 3600, 3 * 3600, EU_EET_START, EU_EET_END),
      // Southern Hemisphere DST
      "Australia/Adelaide" => dst_rule_const(9 * 3600 + 1800, 10 * 3600 + 1800, AU_START, AU_END),
      "Australia/Sydney" | "Australia/Melbourne" | "Australia/Hobart" | "Australia/Canberra" => dst_rule_const(10 * 3600, 11 * 3600, AU_START, AU_END),
      "Australia/Lord_Howe" => dst_rule_const(10 * 3600 + 1800, 11 * 3600, mwd(10, 1, 0, 2, 0), mwd(4, 1, 0, 2, 0)),
      "Pacific/Auckland" => dst_rule_const(12 * 3600, 13 * 3600, NZ_START, NZ_END),
      "Pacific/Chatham" => dst_rule_const(12 * 3600 + 2700, 13 * 3600 + 2700, mwd(9, 5, 0, 2, 45), mwd(4, 1, 0, 3, 45)),
      _ => return None,
    };
    Some(tz)
  }

  fn parse_tz_abbr<'a>(s: &'a str, full: &str) -> Result<&'a str, CronError> {
    let bytes = s.as_bytes();
    if bytes.first() == Some(&b'<') {
      let mut i = 1usize;
      while i < bytes.len() && bytes[i] != b'>' {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-') {
          return Err(CronError(format!("invalid timezone abbreviation in '{full}'")));
        }
        i += 1;
      }
      if i >= bytes.len() || i - 1 < 3 || i - 1 > 16 {
        return Err(CronError(format!("invalid quoted timezone abbreviation in '{full}'")));
      }
      return Ok(&s[i + 1..]);
    }
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
      i += 1;
    }
    if !(3..=16).contains(&i) {
      return Err(CronError(format!("unknown or malformed timezone '{full}'")));
    }
    Ok(&s[i..])
  }

  fn parse_uint_prefix<'a>(s: &'a str, max_digits: usize, full: &str) -> Result<(u32, &'a str), CronError> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut val = 0u32;
    while i < bytes.len() && i < max_digits && bytes[i].is_ascii_digit() {
      val = val.checked_mul(10).and_then(|v| v.checked_add(u32::from(bytes[i] - b'0'))).ok_or_else(|| CronError(format!("numeric overflow in timezone '{full}'")))?;
      i += 1;
    }
    if i == 0 || (i < bytes.len() && bytes[i].is_ascii_digit()) {
      return Err(CronError(format!("invalid numeric field in timezone '{full}'")));
    }
    Ok((val, &s[i..]))
  }

  fn parse_hms_offset<'a>(s: &'a str, max_hour: u32, allow_sign: bool, full: &str) -> Result<(i32, &'a str), CronError> {
    let (sign, rest) = if allow_sign {
      match s.as_bytes().first() {
        Some(&b'+') => (1i32, &s[1..]),
        Some(&b'-') => (-1i32, &s[1..]),
        _ => (1i32, s),
      }
    } else {
      (1i32, s)
    };
    let max_h_digits = if max_hour >= 100 { 3 } else { 2 };
    let (h, mut rest) = parse_uint_prefix(rest, max_h_digits, full)?;
    if h > max_hour {
      return Err(CronError(format!("hour {h} out of range in timezone '{full}'")));
    }
    let mut m = 0u32;
    let mut sec = 0u32;
    if let Some(after_colon) = rest.strip_prefix(':') {
      let (mm, r) = parse_uint_prefix(after_colon, 2, full)?;
      if mm > 59 {
        return Err(CronError(format!("minute {mm} out of range in timezone '{full}'")));
      }
      m = mm;
      rest = r;
      if let Some(after_colon2) = rest.strip_prefix(':') {
        let (ss, r2) = parse_uint_prefix(after_colon2, 2, full)?;
        if ss > 59 {
          return Err(CronError(format!("second {ss} out of range in timezone '{full}'")));
        }
        sec = ss;
        rest = r2;
      }
    }
    let total = (h as i32)
      .checked_mul(3600)
      .and_then(|v| v.checked_add((m as i32) * 60))
      .and_then(|v| v.checked_add(sec as i32))
      .and_then(|v| v.checked_mul(sign))
      .ok_or_else(|| CronError(format!("offset overflow in timezone '{full}'")))?;
    Ok((total, rest))
  }

  fn parse_posix_transition<'a>(s: &'a str, full: &str) -> Result<(DstTransition, &'a str), CronError> {
    let (kind, rest) = if let Some(after_m) = s.strip_prefix('M') {
      let (month, r) = parse_uint_prefix(after_m, 2, full)?;
      let r = r.strip_prefix('.').ok_or_else(|| CronError(format!("malformed M-rule in timezone '{full}'")))?;
      let (week, r) = parse_uint_prefix(r, 1, full)?;
      let r = r.strip_prefix('.').ok_or_else(|| CronError(format!("malformed M-rule in timezone '{full}'")))?;
      let (weekday, r) = parse_uint_prefix(r, 1, full)?;
      (DstTransition::MonthWeekDay { month: month as u8, week: week as u8, weekday: weekday as u8, time_secs: DEFAULT_TRANSITION_TIME_SECS }, r)
    } else if let Some(after_j) = s.strip_prefix('J') {
      let (day, r) = parse_uint_prefix(after_j, 3, full)?;
      (DstTransition::Julian1 { day: day as u16, time_secs: DEFAULT_TRANSITION_TIME_SECS }, r)
    } else {
      let (day, r) = parse_uint_prefix(s, 3, full)?;
      (DstTransition::Julian0 { day: day as u16, time_secs: DEFAULT_TRANSITION_TIME_SECS }, r)
    };
    let (time_secs, rest) = if let Some(after_slash) = rest.strip_prefix('/') { parse_hms_offset(after_slash, 167, true, full)? } else { (DEFAULT_TRANSITION_TIME_SECS, rest) };
    let transition = match kind {
      DstTransition::MonthWeekDay { month, week, weekday, .. } => DstTransition::MonthWeekDay { month, week, weekday, time_secs },
      DstTransition::Julian1 { day, .. } => DstTransition::Julian1 { day, time_secs },
      DstTransition::Julian0 { day, .. } => DstTransition::Julian0 { day, time_secs },
    };
    Ok((transition.validate()?, rest))
  }

  fn parse_posix_tz(tz: &str) -> Result<CronTimeZone, CronError> {
    let rest = parse_tz_abbr(tz, tz)?;
    if rest.is_empty() {
      return Err(CronError(format!("unknown timezone '{tz}'")));
    }
    let (posix_std_off, rest) = parse_hms_offset(rest, 24, true, tz)?;
    let std_utc_off = check_utc_offset(posix_std_off.checked_neg().ok_or_else(|| CronError(format!("offset overflow in timezone '{tz}'")))?)?;
    if rest.is_empty() {
      return CronTimeZone::fixed_offset(std_utc_off);
    }
    let rest = parse_tz_abbr(rest, tz)?;
    let (dst_utc_off, rest) = match rest.as_bytes().first() {
      Some(&b',') => (check_utc_offset(std_utc_off.checked_add(3600).ok_or_else(|| CronError(format!("DST offset overflow in timezone '{tz}'")))?)?, rest),
      Some(&b'+' | &b'-' | b'0'..=b'9') => {
        let (posix_dst_off, r) = parse_hms_offset(rest, 24, true, tz)?;
        let off = check_utc_offset(posix_dst_off.checked_neg().ok_or_else(|| CronError(format!("DST offset overflow in timezone '{tz}'")))?)?;
        (off, r)
      }
      _ => return Err(CronError(format!("missing DST transition rules in timezone '{tz}'"))),
    };
    let rest = rest.strip_prefix(',').ok_or_else(|| CronError(format!("expected ',' before DST start rule in timezone '{tz}'")))?;
    let (start, rest) = parse_posix_transition(rest, tz)?;
    let rest = rest.strip_prefix(',').ok_or_else(|| CronError(format!("expected ',' before DST end rule in timezone '{tz}'")))?;
    let (end, rest) = parse_posix_transition(rest, tz)?;
    if !rest.is_empty() {
      return Err(CronError(format!("unexpected trailing characters '{rest}' in timezone '{tz}'")));
    }
    DstRule::new(std_utc_off, dst_utc_off, start, end).map(CronTimeZone::Dst)
  }
}

#[cfg(feature = "cron-tz")]
pub use tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
  expression: String,
  second: u64,
  minute: u64,
  dow_nth: u64,
  uniform_recip: u64,
  hour: u32,
  dom: [u32; 3], // [exact, last_offsets, nearest_weekday]
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
  first_sod: u32,
  first_ms: u32,
  uniform_period: u32,
  month: u16,
  dow: [u8; 2], // [exact, last]
  flags: u8,
  first_sec: u8,
}

#[inline]
const fn uniform_field_step(mask: u64, span: u32) -> Option<u32> {
  let count = mask.count_ones();
  if count == 0 || !span.is_multiple_of(count) {
    return None;
  }
  if count == 1 {
    return Some(span);
  }
  let step = span / count;
  let first = mask.trailing_zeros();
  if first >= step {
    return None;
  }
  let full = (1u64 << span) - 1;
  if (((mask << step) & full) | (1u64 << first)) == mask { Some(step) } else { None }
}

#[inline]
const fn compute_uniform_period(second: u64, minute: u64, hour: u32) -> u32 {
  if hour == ALL_24_MASK && minute == ALL_60_MASK {
    if let Some(s) = uniform_field_step(second, 60) {
      return s;
    }
  } else if hour == ALL_24_MASK && second.count_ones() == 1 {
    if let Some(m) = uniform_field_step(minute, 60) {
      return m * 60;
    }
  } else if second.count_ones() == 1
    && minute.count_ones() == 1
    && let Some(h) = uniform_field_step(hour as u64, 24)
  {
    return h * 3600;
  }
  0
}

#[inline(always)]
const fn fastmod_u32(n: u32, d: u32, recip: u64) -> u32 {
  let lowbits = recip.wrapping_mul(n as u64);
  (((lowbits as u128) * (d as u128)) >> 64) as u32
}

#[inline]
fn lookup_preset(p: &str) -> Option<&'static str> {
  let b = p.as_bytes();
  let first = b.first()?.to_ascii_lowercase();
  let (name, expanded) = match (first, b.len()) {
    (b'y', 6) => ("yearly", "0 0 0 1 1 *"),
    (b'a', 8) => ("annually", "0 0 0 1 1 *"),
    (b'm', 7) => ("monthly", "0 0 0 1 * *"),
    (b'w', 6) => ("weekly", "0 0 0 * * 0"),
    (b'd', 5) => ("daily", "0 0 0 * * *"),
    (b'm', 8) => ("midnight", "0 0 0 * * *"),
    (b'h', 6) => ("hourly", "0 0 * * * *"),
    _ => return None,
  };
  name.eq_ignore_ascii_case(p).then_some(expanded)
}

#[inline]
fn split_cron_fields(expanded: &str) -> Result<[&str; 6], CronError> {
  if expanded.is_ascii() {
    let bytes = expanded.as_bytes();
    let len = bytes.len();
    let mut fields = [""; 6];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < len {
      while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
      }
      if i >= len {
        break;
      }
      let start = i;
      while i < len && !bytes[i].is_ascii_whitespace() {
        i += 1;
      }
      if count < 6 {
        fields[count] = &expanded[start..i];
      }
      count += 1;
    }
    return match count {
      5 => Ok(["0", fields[0], fields[1], fields[2], fields[3], fields[4]]),
      6 => Ok(fields),
      _ => Err(CronError(format!("expected 5 or 6 cron fields, found {count}"))),
    };
  }
  let mut it = expanded.split_whitespace();
  match std::array::from_fn::<_, 7, _>(|_| it.next()) {
    [Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _] => Ok(["0", m, h, d, mo, dw]),
    [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), None] => Ok([s, m, h, d, mo, dw]),
    _ => Err(CronError(format!("expected 5 or 6 cron fields, found {}", expanded.split_whitespace().count()))),
  }
}

impl CronSchedule {
  pub fn parse(expr: &str) -> Result<Self, CronError> {
    if expr.len() > MAX_CRON_EXPR_BYTES {
      return Err(CronError(format!("cron expression length {} exceeds maximum of {MAX_CRON_EXPR_BYTES} bytes", expr.len())));
    }
    let trimmed = expr.trim();
    let expanded = match trimmed.strip_prefix('@') {
      _ if trimmed.is_empty() => return Err(CronError("cron expression is empty".into())),
      Some(p) => lookup_preset(p).ok_or_else(|| CronError(format!("unknown cron preset: {trimmed}")))?,
      None => trimmed,
    };
    let [s, m, h, d, mo, dw] = split_cron_fields(expanded)?;
    let second = parse_mask(s, FieldKind::Second, 0, 59)?;
    let minute = parse_mask(m, FieldKind::Minute, 0, 59)?;
    let hour = parse_mask(h, FieldKind::Hour, 0, 23)? as u32;
    let month = parse_mask(mo, FieldKind::Month, 1, 12)? as u16;
    let (dom, dom_flags) = parse_dom(d)?;
    let (dow, dow_nth, dow_flags) = parse_dow(dw)?;
    let mut flags = dom_flags | dow_flags;
    if flags & DOM_WILD == 0
      && flags & DOW_WILD != 0
      && (month & MONTHS_31_MASK) == 0
      && !MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (flags & DOM_LW != 0 || ((dom[0] | dom[2]) & valid_days(md)) != 0 || (dom[1] & ((1u32 << md) - 1)) != 0))
    {
      return Err(CronError("cron month and day-of-month combination can never occur".into()));
    }
    let mut uniform_period = compute_uniform_period(second, minute, hour);
    if month == ALL_MONTHS_MASK {
      if (flags & ALL_DAYS_WILD) == ALL_DAYS_WILD {
        flags |= FLAG_ALL_WILD;
        if second == ALL_60_MASK && minute == ALL_60_MASK && hour == ALL_24_MASK {
          flags |= FLAG_EVERY_SEC;
          uniform_period = 1;
        }
      } else if (flags & DOM_WILD) != 0 && (flags & DOW_WILD) == 0 && dow_nth == 0 && dow[1] == 0 && (dow[0] & 0x7F) != 0 {
        flags |= FLAG_DOW_ONLY;
      }
    }
    if (flags & DOM_WILD) == 0 && (flags & DOW_WILD) != 0 && (flags & DOM_LW) == 0 && dom[1] == 0 && dom[2] == 0 {
      flags |= FLAG_DOM_SIMPLE;
    }
    if second.count_ones() == 1 && minute.count_ones() == 1 && hour.count_ones() == 1 {
      flags |= FLAG_SINGLE_TOD;
    }
    let uniform_recip = if uniform_period > 1 && uniform_period < SECS_PER_DAY as u32 { (u64::MAX / u64::from(uniform_period)).wrapping_add(1) } else { 0 };
    let first_sec = second.trailing_zeros() as u8;
    let first_min = minute.trailing_zeros() as u8;
    let first_hour = hour.trailing_zeros() as u8;
    let first_ms = u32::from(first_min) * 60 + u32::from(first_sec);
    let first_sod = u32::from(first_hour) * 3600 + first_ms;
    Ok(Self {
      expression: trimmed.to_owned(),
      second,
      minute,
      dow_nth,
      uniform_recip,
      hour,
      dom,
      #[cfg(feature = "cron-tz")]
      timezone: CronTimeZone::Utc,
      #[cfg(feature = "cron-tz")]
      dst_policy: DstPolicy::default(),
      #[cfg(not(feature = "cron-tz"))]
      utc_offset_secs: 0,
      first_sod,
      first_ms,
      uniform_period,
      month,
      dow,
      flags,
      first_sec,
    })
  }
  pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
    let mut schedule = Self::parse(expr)?;
    #[cfg(feature = "cron-tz")]
    {
      schedule.timezone = CronTimeZone::fixed_offset(utc_offset_secs)?;
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      schedule.utc_offset_secs = check_utc_offset(utc_offset_secs)?;
    }
    Ok(schedule)
  }
  #[cfg(feature = "cron-tz")]
  pub fn parse_with_timezone(expr: &str, timezone: CronTimeZone) -> Result<Self, CronError> {
    let mut schedule = Self::parse(expr)?;
    schedule.timezone = timezone.validate()?;
    Ok(schedule)
  }
  #[cfg(feature = "cron-tz")]
  pub fn parse_in_timezone(expr: &str, tz: &str) -> Result<Self, CronError> {
    Self::parse_with_timezone(expr, CronTimeZone::parse(tz)?)
  }
  #[cfg(feature = "cron-tz")]
  pub fn with_timezone(mut self, timezone: CronTimeZone) -> Result<Self, CronError> {
    self.timezone = timezone.validate()?;
    Ok(self)
  }
  #[cfg(feature = "cron-tz")]
  pub const fn with_dst_policy(mut self, dst_policy: DstPolicy) -> Self {
    self.dst_policy = dst_policy;
    self
  }
  #[cfg(feature = "cron-tz")]
  pub const fn timezone(&self) -> &CronTimeZone {
    &self.timezone
  }
  #[cfg(feature = "cron-tz")]
  pub const fn dst_policy(&self) -> DstPolicy {
    self.dst_policy
  }
  pub const fn utc_offset_secs(&self) -> i32 {
    #[cfg(feature = "cron-tz")]
    {
      self.timezone.std_offset_secs()
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      self.utc_offset_secs
    }
  }
  pub fn expression(&self) -> &str {
    &self.expression
  }
  #[inline]
  pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
    let next = after_unix_secs.checked_add(1)?;
    #[cfg(feature = "cron-tz")]
    {
      match self.timezone {
        CronTimeZone::Utc => self.next_local_secs_at_or_after(next),
        CronTimeZone::FixedOffset(off) => {
          let off = i64::from(off);
          self.next_local_secs_at_or_after(next.checked_add(off)?)?.checked_sub(off)
        }
        CronTimeZone::Dst(rule) => self.next_utc_secs_dst(next, rule),
      }
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      if self.utc_offset_secs == 0 {
        self.next_local_secs_at_or_after(next)
      } else {
        let off = i64::from(self.utc_offset_secs);
        self.next_local_secs_at_or_after(next.checked_add(off)?)?.checked_sub(off)
      }
    }
  }
  #[cfg(feature = "cron-tz")]
  fn next_utc_secs_dst(&self, mut cur_utc: i64, rule: DstRule) -> Option<i64> {
    let max_off = i64::from(rule.max_offset_secs());
    for _ in 0..MAX_DST_SEGMENT_STEPS {
      let seg = rule.segment_at_utc(cur_utc)?;
      let off = i64::from(seg.offset);
      let prev_off = i64::from(seg.prev_offset);
      let next_off = i64::from(seg.next_offset);

      // If cur_utc sits right on a spring-forward transition instant, check whether a
      // skipped local time in the preceding gap should fire here under ShiftForward.
      if cur_utc == seg.start_utc && off > prev_off && self.dst_policy.gap == DstGapPolicy::ShiftForward {
        let gap_start_local = seg.start_utc.checked_add(prev_off)?;
        let gap_end_local = seg.start_utc.checked_add(off)?;
        if let Some(gap_cand) = self.next_local_secs_at_or_after(gap_start_local)
          && gap_cand < gap_end_local
        {
          return Some(seg.start_utc);
        }
      }

      // If cur_utc is in the first half of an upcoming fold and policy is Second,
      // skip directly to the second half starting at seg.end_utc.
      if next_off < off {
        let fold_len = off - next_off;
        let fold_first_start_utc = seg.end_utc.checked_sub(fold_len)?;
        if cur_utc >= fold_first_start_utc && self.dst_policy.fold == DstFoldPolicy::Second {
          cur_utc = seg.end_utc;
          continue;
        }
      }

      // Compute local search start; if cur_utc is in the second half of a fold and
      // policy is First, skip past the repeated local interval.
      let mut local_start = cur_utc.checked_add(off)?;
      if off < prev_off {
        let fold_len = prev_off - off;
        let fold_second_end_utc = seg.start_utc.checked_add(fold_len)?;
        if cur_utc < fold_second_end_utc && self.dst_policy.fold == DstFoldPolicy::First {
          local_start = seg.start_utc.checked_add(prev_off)?;
        }
      }

      let cand_local = self.next_local_secs_at_or_after(local_start)?;
      let cand_utc = cand_local.checked_sub(off)?;
      if cand_utc < seg.end_utc {
        if next_off < off {
          let fold_len = off - next_off;
          let fold_first_start_utc = seg.end_utc.checked_sub(fold_len)?;
          if cand_utc >= fold_first_start_utc && self.dst_policy.fold == DstFoldPolicy::Second {
            return cand_local.checked_sub(next_off);
          }
        }
        return Some(cand_utc);
      }

      // cand_local falls at or after seg.end_utc.
      if next_off > off {
        // Spring-forward gap: [seg.end_utc + off, seg.end_utc + next_off).
        let gap_end_local = seg.end_utc.checked_add(next_off)?;
        if cand_local < gap_end_local {
          if self.dst_policy.gap == DstGapPolicy::ShiftForward {
            return Some(seg.end_utc);
          }
          cur_utc = seg.end_utc;
        } else {
          // Safe jump past intermediate DST transitions when cand_local is far ahead.
          cur_utc = cand_local.checked_sub(max_off)?.max(seg.end_utc);
        }
      } else {
        // Fall-back fold: advance to seg.end_utc so the second half is evaluated.
        cur_utc = seg.end_utc;
      }
    }
    None
  }
  #[inline]
  pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
    let secs = if after_unix_millis >= 0 { (after_unix_millis as u64 / 1_000) as i64 } else { after_unix_millis.div_euclid(1_000) };
    self.next_utc_secs_after(secs)?.checked_mul(1_000)
  }
  #[inline(always)]
  fn next_hms_delta(&self, sod: u32, rem: u32, h: u8, m: u8, s: u8) -> Option<u32> {
    if (self.hour & (1u32 << h)) != 0 {
      if (self.minute & (1u64 << m)) != 0
        && let Some(ns) = next_bit(self.second, s)
      {
        return Some(u32::from(ns - s));
      }
      if let Some(nm) = next_bit(self.minute, m + 1) {
        return Some(u32::from(nm) * 60 + u32::from(self.first_sec) - rem);
      }
    }
    next_bit(u64::from(self.hour), h + 1).map(|nh| u32::from(nh) * 3600 + self.first_ms - sod)
  }
  #[inline(always)]
  fn next_sod_delta(&self, sod: u32) -> Option<u32> {
    if (self.flags & FLAG_SINGLE_TOD) != 0 {
      return (sod <= self.first_sod).then(|| self.first_sod - sod);
    }
    let p = self.uniform_period;
    if p != 0 && p < SECS_PER_DAY as u32 {
      if sod <= self.first_sod {
        return Some(self.first_sod - sod);
      }
      let rem = fastmod_u32(sod - self.first_sod, p, self.uniform_recip);
      let delta = if rem == 0 { 0 } else { p - rem };
      return (sod + delta < SECS_PER_DAY as u32).then_some(delta);
    }
    let h = (sod / 3600) as u8;
    let rem = sod - u32::from(h) * 3600;
    let m = (rem / 60) as u8;
    let s = (rem - u32::from(m) * 60) as u8;
    self.next_hms_delta(sod, rem, h, m, s)
  }
  #[inline]
  fn next_local_secs_at_or_after(&self, local_secs: i64) -> Option<i64> {
    // O(1) calendar-free fast path when all months and all days match.
    if (self.flags & FLAG_ALL_WILD) != 0 {
      if (self.flags & FLAG_EVERY_SEC) != 0 {
        return Some(local_secs);
      }
      let sod = if local_secs >= 0 { (local_secs as u64 % SECS_PER_DAY as u64) as u32 } else { local_secs.rem_euclid(SECS_PER_DAY) as u32 };
      let p = self.uniform_period;
      if p != 0 {
        let delta = if p == SECS_PER_DAY as u32 {
          if sod <= self.first_sod { self.first_sod - sod } else { SECS_PER_DAY as u32 + self.first_sod - sod }
        } else {
          let n = if sod >= self.first_sod { sod - self.first_sod } else { sod + (SECS_PER_DAY as u32 - self.first_sod) };
          let rem = fastmod_u32(n, p, self.uniform_recip);
          if rem == 0 { 0 } else { p - rem }
        };
        return local_secs.checked_add(i64::from(delta));
      }
      let delta = self.next_sod_delta(sod).unwrap_or(SECS_PER_DAY as u32 + self.first_sod - sod);
      return local_secs.checked_add(i64::from(delta));
    }
    self.next_local_secs_calendar(local_secs)
  }
  fn next_local_secs_calendar(&self, local_secs: i64) -> Option<i64> {
    let (days, sod) = if local_secs >= 0 {
      let u = local_secs as u64;
      ((u / SECS_PER_DAY as u64) as i64, (u % SECS_PER_DAY as u64) as u32)
    } else {
      (local_secs.div_euclid(SECS_PER_DAY), local_secs.rem_euclid(SECS_PER_DAY) as u32)
    };
    // O(1) calendar-free fast path for pure weekday schedules across all months (e.g. MON-FRI, @weekly).
    if (self.flags & FLAG_DOW_ONLY) != 0 {
      let dow = dow_from_days(days);
      let dow_mask = self.dow[0] & 0x7F;
      if (dow_mask & (1u8 << dow)) != 0
        && let Some(delta) = self.next_sod_delta(sod)
      {
        return local_secs.checked_add(i64::from(delta));
      }
      let doubled = u32::from(dow_mask) | (u32::from(dow_mask) << 7);
      let delta_days = i64::from((doubled >> (dow + 1)).trailing_zeros()) + 1;
      return local_secs.checked_add(delta_days * SECS_PER_DAY + i64::from(self.first_sod) - i64::from(sod));
    }
    let (y0, mon, dom) = civil_from_days(days);
    let month_start_days = days - i64::from(dom - 1);
    if (self.month & (1 << mon)) != 0 {
      let simple = (self.flags & FLAG_DOM_SIMPLE) != 0;
      let dm = if simple { self.dom[0] } else { self.day_mask_with_start(y0, mon, month_start_days) };
      if (dm & (1 << dom)) != 0
        && let Some(delta) = self.next_sod_delta(sod)
      {
        return local_secs.checked_add(i64::from(delta));
      }
      let dm = if simple { dm & valid_days(days_in_month(y0, mon)) } else { dm };
      if let Some(d) = next_bit(u64::from(dm), dom + 1) {
        return compose_secs_sod(month_start_days + i64::from(d - 1), self.first_sod);
      }
    }
    let leap0 = is_leap_year(y0);
    let y0_start = month_start_days - i64::from(CUM_DAYS[usize::from(leap0)][usize::from(mon - 1)]);
    let (sy, sm, mut year_start) =
      if (self.month & (1 << mon)) != 0 { if mon < 12 { (y0, mon + 1, y0_start) } else { (y0.checked_add(1)?, 1, y0_start.checked_add(365 + i64::from(leap0))?) } } else { (y0, mon, y0_start) };
    let end_year = sy.saturating_add(40);
    for y in sy..=end_year {
      let leap = is_leap_year(y);
      let cum = &CUM_DAYS[usize::from(leap)];
      let mut mc = if y == sy { sm } else { 1 };
      while let Some(mo) = next_bit(u64::from(self.month), mc) {
        let d1 = year_start.checked_add(i64::from(cum[usize::from(mo - 1)]))?;
        let dm = self.day_mask_with_start(y, mo, d1);
        if dm != 0 {
          let d = dm.trailing_zeros() as u8;
          return compose_secs_sod(d1.checked_add(i64::from(d - 1))?, self.first_sod);
        }
        mc = mo + 1;
      }
      year_start = year_start.checked_add(365 + i64::from(leap))?;
    }
    None
  }
  #[inline]
  fn day_mask_with_start(&self, y: i64, m: u8, first_day: i64) -> u32 {
    let dim = days_in_month(y, m);
    let valid = valid_days(dim);
    if (self.flags & FLAG_DOM_SIMPLE) != 0 {
      return self.dom[0] & valid;
    }
    let (dom_w, dow_w) = (self.flags & DOM_WILD != 0, self.flags & DOW_WILD != 0);
    if dim == 0 || (dom_w && dow_w) {
      return valid;
    }
    let first = if !dow_w || self.flags & DOM_LW != 0 || self.dom[2] != 0 { dow_from_days(first_day) } else { 0 };
    let dom = if dom_w {
      0
    } else {
      let w = self.dom[2] & valid;
      (self.dom[0] & valid)
        | if self.dom[1] != 0 { (self.dom[1].reverse_bits() >> (31 - dim)) & valid } else { 0 }
        | if self.flags & DOM_LW != 0 { 1u32 << (dim - [2, 0, 0, 0, 0, 0, 1][usize::from((first + dim - 1) % 7)]) } else { 0 }
        | if w != 0 {
          let (last, sats, suns) = (1u32 << dim, w & dow_days(first, valid, 0x40), w & dow_days(first, valid, 0x01));
          (w & dow_days(first, valid, 0x3E)) | ((sats & 2) << 2) | ((sats & !2) >> 1) | ((suns & last) >> 2) | ((suns & !last) << 1)
        } else {
          0
        }
    };
    if dow_w {
      return dom;
    }
    let nth = if self.dow_nth == 0 { 0 } else { (0..5u32).fold(0u32, |a, k| a | (rot7(((self.dow_nth >> (k * 7)) & 0x7F) as u8, first) << (k * 7 + 1))) & valid };
    let dow = dow_days(first, valid, self.dow[0] & 0x7F) | if self.dow[1] != 0 { dow_days(first, valid, self.dow[1] & 0x7F) & (0x7Fu32 << (dim - 6)) } else { 0 } | nth;
    if dom_w { dow } else { (dom | dow) & valid }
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
fn de_bounded_cow<'de, 'a, D: Deserializer<'de>>(d: D) -> Result<std::borrow::Cow<'a, str>, D::Error> {
  de_bounded_string::<MAX_CRON_EXPR_BYTES, D>(d).map(std::borrow::Cow::Owned)
}
#[derive(Serialize, Deserialize)]
struct Wire<'a> {
  #[serde(deserialize_with = "de_bounded_cow")]
  expression: std::borrow::Cow<'a, str>,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
}
impl Serialize for CronSchedule {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    Wire {
      expression: std::borrow::Cow::Borrowed(&self.expression),
      #[cfg(feature = "cron-tz")]
      timezone: self.timezone,
      #[cfg(feature = "cron-tz")]
      dst_policy: self.dst_policy,
      #[cfg(not(feature = "cron-tz"))]
      utc_offset_secs: self.utc_offset_secs,
    }
    .serialize(s)
  }
}
impl<'de> Deserialize<'de> for CronSchedule {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let w = Wire::deserialize(d)?;
    #[cfg(feature = "cron-tz")]
    {
      Self::parse_with_timezone(&w.expression, w.timezone).map(|s| s.with_dst_policy(w.dst_policy)).map_err(serde::de::Error::custom)
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      Self::parse_with_offset(&w.expression, w.utc_offset_secs).map_err(serde::de::Error::custom)
    }
  }
}

#[inline]
fn try_parse_small_uint(bytes: &[u8]) -> Option<u32> {
  match bytes {
    [a @ b'0'..=b'9'] => Some(u32::from(a - b'0')),
    [a @ b'0'..=b'9', b @ b'0'..=b'9'] => Some(u32::from(a - b'0') * 10 + u32::from(b - b'0')),
    _ => None,
  }
}

#[inline]
fn for_each_item(raw: &str, field: FieldKind, mut f: impl FnMut(&str) -> Result<(), CronError>) -> Result<(), CronError> {
  if !raw.as_bytes().contains(&b',') {
    if raw.is_empty() {
      return Err(CronError(format!("empty segment in {} field", field.name())));
    }
    return f(raw);
  }
  for (idx, item) in raw.split(',').enumerate() {
    if idx >= MAX_CRON_FIELD_SEGMENTS {
      return Err(CronError(format!("too many segments in {} field (max {MAX_CRON_FIELD_SEGMENTS})", field.name())));
    }
    if item.is_empty() {
      return Err(CronError(format!("empty segment in {} field", field.name())));
    }
    f(item)?;
  }
  Ok(())
}

#[inline]
fn try_parse_small_range(bytes: &[u8], min: u32, max: u32) -> Option<(u32, u32)> {
  let dash = bytes.iter().position(|&b| b == b'-')?;
  let a = try_parse_small_uint(&bytes[..dash])?;
  let b = try_parse_small_uint(&bytes[dash + 1..])?;
  (a >= min && b >= min && a <= max && b <= max && a <= b).then_some((a, b))
}

#[inline]
fn try_parse_dow_abbr(bytes: &[u8]) -> Option<u32> {
  if let &[a, b, c] = bytes
    && a.is_ascii_alphabetic()
    && b.is_ascii_alphabetic()
    && c.is_ascii_alphabetic()
  {
    return match &[a | 0x20, b | 0x20, c | 0x20] {
      b"sun" => Some(0),
      b"mon" => Some(1),
      b"tue" => Some(2),
      b"wed" => Some(3),
      b"thu" => Some(4),
      b"fri" => Some(5),
      b"sat" => Some(6),
      _ => None,
    };
  }
  None
}

#[inline]
fn parse_dom(raw: &str) -> Result<([u32; 3], u8), CronError> {
  let bytes = raw.as_bytes();
  if matches!(bytes, b"*" | b"?") {
    return Ok(([0; 3], DOM_WILD));
  }
  if let Some(v) = try_parse_small_uint(bytes)
    && (1..=31).contains(&v)
  {
    return Ok(([1u32 << v, 0, 0], 0));
  }
  if let Some(comma) = bytes.iter().position(|&b| b == b',')
    && let Some(a) = try_parse_small_uint(&bytes[..comma])
    && let Some(b) = try_parse_small_uint(&bytes[comma + 1..])
    && (1..=31).contains(&a)
    && (1..=31).contains(&b)
  {
    return Ok(([(1u32 << a) | (1u32 << b), 0, 0], 0));
  }
  let (mut dom, mut flags) = ([0u32; 3], 0u8);
  for_each_item(raw, FieldKind::Dom, |item| {
    match item.as_bytes() {
      [b'L' | b'l'] => dom[1] |= 1,
      [b'L' | b'l', b'W' | b'w'] => flags |= DOM_LW,
      [b'L' | b'l', b'-', _, ..] => dom[1] |= 1u32 << parse_range(&item[2..], FieldKind::Dom, item, 1, 30, "day-of-month L offset")?,
      [.., b'W' | b'w'] => dom[2] |= 1u32 << parse_range(&item[..item.len() - 1], FieldKind::Dom, item, 1, 31, "day-of-month")?,
      _ => dom[0] |= parse_mask_item(item, FieldKind::Dom, 1, 31)? as u32,
    }
    Ok(())
  })?;
  Ok((dom, flags))
}

#[inline]
fn parse_dow(raw: &str) -> Result<([u8; 2], u64, u8), CronError> {
  let bytes = raw.as_bytes();
  if matches!(bytes, b"*" | b"?") {
    return Ok(([0; 2], 0, DOW_WILD));
  }
  if let Some(v) = try_parse_small_uint(bytes)
    && v <= 7
  {
    return Ok(([1u8 << (v % 7), 0], 0, 0));
  }
  if let [a @ b'0'..=b'6', b'-', b @ b'0'..=b'6'] = bytes
    && a <= b
  {
    let (sa, sb) = (a - b'0', b - b'0');
    return Ok(([(((1u16 << (sb - sa + 1)) - 1) << sa) as u8, 0], 0, 0));
  }
  if bytes.len() == 7
    && bytes[3] == b'-'
    && let Some(sa) = try_parse_dow_abbr(&bytes[..3])
    && let Some(sb) = try_parse_dow_abbr(&bytes[4..])
    && sa <= sb
  {
    return Ok(([(((1u16 << (sb - sa + 1)) - 1) << sa) as u8, 0], 0, 0));
  }
  let (mut dow, mut nth) = ([0u8; 2], 0u64);
  for_each_item(raw, FieldKind::Dow, |item| {
    if let Some((l, r)) = item.split_once('#') {
      if l.is_empty() || r.is_empty() || r.contains('#') {
        return Err(CronError(format!("invalid token '{item}' in day-of-week field")));
      }
      let w = parse_val(l, FieldKind::Dow, 0, 7)? % 7;
      nth |= 1u64 << ((parse_range(r, FieldKind::Dow, item, 1, 5, "day-of-week # occurrence")? - 1) * 7 + w);
    } else if matches!(item.as_bytes(), [_, .., b'L' | b'l']) {
      dow[1] |= 1u8 << (parse_val(&item[..item.len() - 1], FieldKind::Dow, 0, 7)? % 7);
    } else {
      dow[0] |= parse_mask_item(item, FieldKind::Dow, 0, 7)? as u8;
    }
    Ok(())
  })?;
  Ok((dow, nth, 0))
}

#[inline]
fn parse_mask(raw: &str, field: FieldKind, min: u32, max: u32) -> Result<u64, CronError> {
  let bytes = raw.as_bytes();
  if bytes == b"*" {
    return Ok(((1u64 << (max - min + 1)) - 1) << min);
  }
  if let Some(v) = try_parse_small_uint(bytes)
    && v >= min
    && v <= max
  {
    return Ok(1u64 << v);
  }
  if let Some((a, b)) = try_parse_small_range(bytes, min, max) {
    return Ok(((1u64 << (b - a + 1)) - 1) << a);
  }
  if let [b'*', b'/', rest @ ..] = bytes
    && let Some(step) = try_parse_small_uint(rest)
    && step > 0
  {
    if min == 0 && step <= 60 {
      let full = (1u64 << (max + 1)) - 1;
      return Ok(STEP_60_MASKS[step as usize] & full);
    }
    let mut mask = 0u64;
    let mut v = min;
    while v <= max {
      mask |= 1u64 << v;
      v += step;
    }
    return Ok(mask);
  }
  let mut mask = 0u64;
  for_each_item(raw, field, |it| {
    mask |= parse_mask_item(it, field, min, max)?;
    Ok(())
  })?;
  Ok(mask)
}

fn parse_mask_item(item: &str, field: FieldKind, min: u32, max: u32) -> Result<u64, CronError> {
  let is_dow = field == FieldKind::Dow;
  let cmax = if is_dow { 6 } else { max };
  let (base, step) = match item.split_once('/') {
    Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => match parse_u32(r, field, item)? {
      0 => return Err(CronError(format!("step value must be > 0 in {} field", field.name()))),
      s => (l, Some(s)),
    },
    Some(_) => return Err(CronError(format!("invalid token '{item}' in {} field", field.name()))),
    None => (item, None),
  };
  let (start, end) = match base.split_once('-') {
    None if base == "*" => (min, cmax),
    Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => (parse_val(a, field, min, max)?, parse_val(b, field, min, max)?),
    Some(_) => return Err(CronError(format!("invalid token '{item}' in {} field", field.name()))),
    None => {
      let a = parse_val(base, field, min, max)?;
      (a, if step.is_none() || (is_dow && a == 7) { a } else { cmax })
    }
  };
  let step = step.unwrap_or(1);
  if step == 1 && start <= end {
    return Ok(if is_dow && end == 7 { (if start < 7 { ((1u64 << (7 - start)) - 1) << start } else { 0 }) | 1 } else { ((1u64 << (end - start + 1)) - 1) << start });
  }
  let mut mask = 0u64;
  if start <= end {
    let mut v = start;
    while v <= end {
      mask |= 1u64 << if is_dow { v % 7 } else { v };
      v = match v.checked_add(step) {
        Some(n) => n,
        None => break,
      };
    }
  } else {
    let first_len = cmax.saturating_add(1).saturating_sub(start);
    let total = first_len + (end - min + 1);
    let mut off = 0u32;
    while off < total {
      let v = if off < first_len { start + off } else { min + (off - first_len) };
      mask |= 1u64 << if is_dow { v % 7 } else { v };
      off = match off.checked_add(step) {
        Some(n) => n,
        None => break,
      };
    }
  }
  Ok(mask)
}

#[inline]
fn parse_val(tok: &str, field: FieldKind, min: u32, max: u32) -> Result<u32, CronError> {
  if let &[a, b, c] = tok.as_bytes() {
    match field {
      FieldKind::Month => {
        let low = [a | 0x20, b | 0x20, c | 0x20];
        let m = match &low {
          b"jan" => 1,
          b"feb" => 2,
          b"mar" => 3,
          b"apr" => 4,
          b"may" => 5,
          b"jun" => 6,
          b"jul" => 7,
          b"aug" => 8,
          b"sep" => 9,
          b"oct" => 10,
          b"nov" => 11,
          b"dec" => 12,
          _ => 0,
        };
        if m != 0 && a.is_ascii_alphabetic() && b.is_ascii_alphabetic() && c.is_ascii_alphabetic() {
          return Ok(m);
        }
      }
      FieldKind::Dow => {
        let low = [a | 0x20, b | 0x20, c | 0x20];
        let d = match &low {
          b"sun" => 0,
          b"mon" => 1,
          b"tue" => 2,
          b"wed" => 3,
          b"thu" => 4,
          b"fri" => 5,
          b"sat" => 6,
          _ => 8,
        };
        if d < 7 && a.is_ascii_alphabetic() && b.is_ascii_alphabetic() && c.is_ascii_alphabetic() {
          return Ok(d);
        }
      }
      _ => {}
    }
  }
  parse_range(tok, field, tok, min, max, field.name())
}

#[inline]
fn parse_range(s: &str, field: FieldKind, full: &str, min: u32, max: u32, label: &str) -> Result<u32, CronError> {
  let v = parse_u32(s, field, full)?;
  if v >= min && v <= max { Ok(v) } else { Err(CronError(format!("value {v} out of range for {label} ({min}..={max})"))) }
}

#[inline]
fn parse_u32(s: &str, field: FieldKind, full: &str) -> Result<u32, CronError> {
  let bytes = s.as_bytes();
  if let Some(v) = try_parse_small_uint(bytes) {
    return Ok(v);
  }
  if bytes.is_empty() {
    return Err(CronError(format!("invalid token '{full}' in {} field", field.name())));
  }
  let mut val = 0u32;
  for &b in bytes {
    let d = b.wrapping_sub(b'0');
    if d > 9 {
      return Err(CronError(format!("invalid token '{full}' in {} field", field.name())));
    }
    val = match val.checked_mul(10).and_then(|v| v.checked_add(u32::from(d))) {
      Some(v) => v,
      None => return Err(CronError(format!("invalid token '{full}' in {} field", field.name()))),
    };
  }
  Ok(val)
}

#[inline]
const fn is_leap_year(y: i64) -> bool {
  (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}
#[inline]
const fn valid_days(dim: u8) -> u32 {
  ((1u64 << (dim as u32 + 1)) - 2) as u32
}
#[inline]
fn dow_from_days(days: i64) -> u8 {
  if days >= -4 { (((days + 4) as u64) % 7) as u8 } else { (days + 4).rem_euclid(7) as u8 }
}
#[inline]
fn rot7(dw: u8, first: u8) -> u32 {
  u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F)
}
#[inline]
fn dow_days(first: u8, valid: u32, dw: u8) -> u32 {
  let r = rot7(dw, first);
  ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid
}
#[inline(always)]
fn next_bit(mask: u64, from: u8) -> Option<u8> {
  let s = mask >> from;
  (s != 0).then(|| from + s.trailing_zeros() as u8)
}
#[inline]
fn compose_secs_sod(days: i64, sod: u32) -> Option<i64> {
  days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(sod))
}
#[inline]
const fn days_in_month_leap(leap: bool, m: u8) -> u8 {
  match m {
    2 => 28 + leap as u8,
    1..=12 => MAX_D[(m - 1) as usize],
    _ => 0,
  }
}
#[inline]
const fn days_in_month(y: i64, m: u8) -> u8 {
  days_in_month_leap(is_leap_year(y), m)
}
