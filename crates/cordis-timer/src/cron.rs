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
  let (mut tbl, mut s) = ([0u64; 61], 1usize);
  while s <= 60 {
    let (mut m, mut v) = (0u64, 0usize);
    while v < 60 {
      m |= 1u64 << v;
      v += s;
    }
    tbl[s] = m;
    s += 1;
  }
  tbl
};
const F_SEC: u8 = 0;
const F_MIN: u8 = 1;
const F_HOUR: u8 = 2;
const F_DOM: u8 = 3;
const F_MON: u8 = 4;
const F_DOW: u8 = 5;

macro_rules! pub_const_methods {
  ($( $(#[$m:meta])* $n:ident(&$this:ident $(, $a:ident : $t:ty)*) -> $r:ty => $b:expr ),* $(,)?) => {
    $( $(#[$m])* pub const fn $n(&$this $(, $a : $t)*) -> $r { $b } )*
  };
  (mut $( $(#[$m:meta])* $n:ident($this:ident $(, $a:ident : $t:ty)*) -> $r:ty => $b:expr ),* $(,)?) => {
    $( $(#[$m])* pub const fn $n(mut $this $(, $a : $t)*) -> $r { $b } )*
  };
}

def_fns!(const field_name(kind: u8) -> &'static str => ["second", "minute", "hour", "day-of-month", "month", "day-of-week"][kind as usize]);
fn de_bounded_string<'de, const MAX: usize, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  let s = String::deserialize(d)?;
  (s.len() <= MAX).then_some(s).ok_or_else(|| serde::de::Error::custom(format!("string length exceeds maximum of {MAX} bytes")))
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

#[derive(Clone)]
enum ExprText {
  Inline { len: u8, buf: [u8; 30] },
  Heap(Box<str>),
}
impl ExprText {
  #[inline]
  fn from_str_inline(s: &str) -> Self {
    let b = s.as_bytes();
    if b.len() <= 30 {
      let mut buf = [0u8; 30];
      buf[..b.len()].copy_from_slice(b);
      Self::Inline { len: b.len() as u8, buf }
    } else {
      Self::Heap(Box::from(s))
    }
  }
  #[inline]
  fn as_bytes(&self) -> &[u8] {
    match self {
      Self::Inline { len, buf } => &buf[..usize::from(*len)],
      Self::Heap(s) => s.as_bytes(),
    }
  }
  #[inline]
  fn as_str(&self) -> &str {
    match self {
      Self::Inline { len, buf } => std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or(""),
      Self::Heap(s) => s,
    }
  }
}
impl PartialEq for ExprText {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.as_bytes() == other.as_bytes()
  }
}
impl Eq for ExprText {}
impl fmt::Debug for ExprText {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(self.as_str(), f)
  }
}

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
    pub_const_methods!(mut
      with_gap(self, gap: DstGapPolicy) -> Self => { self.gap = gap; self },
      with_fold(self, fold: DstFoldPolicy) -> Self => { self.fold = fold; self },
    );
  }
  macro_rules! impl_validated_serde {
    ($ty:ty) => {
      impl Serialize for $ty {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
          Self::serialize(self, s)
        }
      }
      impl<'de> Deserialize<'de> for $ty {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
          Self::deserialize(d)?.validate().map_err(serde::de::Error::custom)
        }
      }
    };
  }
  /// Annual DST transition rule following POSIX TZ semantics.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(remote = "Self")]
  pub enum DstTransition {
    /// `Mm.w.d[/time]`: `month` in `1..=12`, `week` in `1..=5` (`5` = last), `weekday` in `0..=6` (`0` = Sun).
    MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 },
    /// `Jn[/time]`: 1-based Julian day `1..=365` ignoring Feb 29 (day 60 is always Mar 1).
    Julian1 { day: u16, time_secs: i32 },
    /// `n[/time]`: 0-based Julian day `0..=365` counting Feb 29 in leap years (`0` is Jan 1).
    Julian0 { day: u16, time_secs: i32 },
  }
  impl_validated_serde!(DstTransition);
  fn check_range<T: PartialOrd + fmt::Display>(val: T, min: T, max: T, label: &str) -> Result<(), CronError> {
    (val >= min && val <= max).then_some(()).ok_or_else(|| CronError(format!("DST transition {label} {val} out of range ({min}..={max})")))
  }
  impl DstTransition {
    fn validate(self) -> Result<Self, CronError> {
      match self {
        Self::MonthWeekDay { month, week, weekday, .. } => {
          check_range(month, 1, 12, "month")?;
          check_range(week, 1, 5, "week")?;
          check_range(weekday, 0, 6, "weekday")?;
        }
        Self::Julian1 { day, .. } => check_range(day, 1, 365, "Julian day")?,
        Self::Julian0 { day, .. } => check_range(day, 0, 365, "zero-based Julian day")?,
      }
      let t = self.time_secs();
      (-MAX_TRANSITION_TIME_SECS..=MAX_TRANSITION_TIME_SECS).contains(&t).then_some(self).ok_or_else(|| CronError(format!("DST transition time {t}s out of range")))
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
          let diff = weekday + 7 - dow_from_days(month_start);
          let first_occ = 1 + if diff >= 7 { diff - 7 } else { diff };
          let day = if week == 5 { first_occ + if dim - first_occ >= 28 { 28 } else { 21 } } else { first_occ + (week - 1) * 7 };
          (month_start.checked_add(i64::from(day - 1))?, time_secs)
        }
        Self::Julian1 { day, time_secs } => (year_start.checked_add(i64::from(day - 1) + i64::from(leap && day >= 60))?, time_secs),
        Self::Julian0 { day, time_secs } => (year_start.checked_add(i64::from(day))?, time_secs),
      };
      days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(time_secs))?.checked_sub(i64::from(before_offset_secs))
    }
  }
  /// Structured annual DST rule with standard/DST UTC offsets and start/end transition rules.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(remote = "Self")]
  pub struct DstRule {
    std_offset_secs: i32,
    dst_offset_secs: i32,
    start: DstTransition,
    end: DstTransition,
  }
  impl_validated_serde!(DstRule);
  #[derive(Clone, Copy)]
  pub(super) struct OffsetSegment {
    pub(super) start_utc: i64,
    pub(super) end_utc: i64,
    pub(super) offset: i32,
    pub(super) prev_offset: i32,
    pub(super) next_offset: i32,
    pub(super) end_approx: bool,
  }
  impl DstRule {
    pub fn new(std_offset_secs: i32, dst_offset_secs: i32, start: DstTransition, end: DstTransition) -> Result<Self, CronError> {
      let (std_offset_secs, dst_offset_secs) = (check_utc_offset(std_offset_secs)?, check_utc_offset(dst_offset_secs)?);
      ensure!(std_offset_secs != dst_offset_secs, CronError("DST offset must differ from standard offset".into()));
      let (start, end) = (start.validate()?, end.validate()?);
      ensure!(start != end, CronError("DST start and end transitions cannot be identical".into()));
      Ok(Self { std_offset_secs, dst_offset_secs, start, end })
    }
    pub_const_methods!(
      std_offset_secs(&self) -> i32 => self.std_offset_secs,
      dst_offset_secs(&self) -> i32 => self.dst_offset_secs,
      start(&self) -> DstTransition => self.start,
      end(&self) -> DstTransition => self.end,
      max_offset_secs(&self) -> i32 => if self.std_offset_secs > self.dst_offset_secs { self.std_offset_secs } else { self.dst_offset_secs },
    );
    pub_methods!(
      /// Returns the UTC offset in seconds active at `utc_secs`.
      offset_at_utc(&self, utc_secs: i64) -> i32 => self.segment_at_utc(utc_secs, true).map_or(self.std_offset_secs, |seg| seg.offset),
    );
    #[inline]
    fn year_start_offset(year_start: i64, leap: bool, delta_year: i64, year: i64) -> Option<(i64, bool)> {
      let ly = is_leap_year(year.checked_add(delta_year)?);
      let ys = if delta_year < 0 { year_start.checked_sub(365 + i64::from(ly))? } else { year_start.checked_add(365 + i64::from(leap))? };
      Some((ys, ly))
    }
    #[inline]
    fn pair_in_year(self, year_start: i64, leap: bool) -> Option<(i64, i64)> {
      Some((self.start.utc_secs_in_year_with_start(year_start, leap, self.std_offset_secs)?, self.end.utc_secs_in_year_with_start(year_start, leap, self.dst_offset_secs)?))
    }
    fn validate(self) -> Result<Self, CronError> {
      Self::new(self.std_offset_secs, self.dst_offset_secs, self.start, self.end)
    }
    #[inline]
    pub(super) fn segment_at_utc(self, utc_secs: i64, allow_approx: bool) -> Option<OffsetSegment> {
      let days = div_euclid_pos(utc_secs, SECS_PER_DAY);
      let (year, mon, day) = civil_from_days(days);
      let leap = is_leap_year(year);
      let year_start = days - i64::from(CUM_DAYS[usize::from(leap)][usize::from(mon - 1)]) - i64::from(day - 1);
      let (s0, e0) = self.pair_in_year(year_start, leap)?;
      if (0..SECS_PER_DAY as i32).contains(&self.start.time_secs())
        && (0..SECS_PER_DAY as i32).contains(&self.end.time_secs())
        && s0 != e0
        && let Some(ys_secs) = year_start.checked_mul(SECS_PER_DAY)
        && let Some(ye_secs) = year_start.checked_add(365 + i64::from(leap)).and_then(|d| d.checked_mul(SECS_PER_DAY))
      {
        let (t_early, off_before, off_mid, t_late, off_after, early_is_start) =
          if s0 < e0 { (s0, self.std_offset_secs, self.dst_offset_secs, e0, self.std_offset_secs, true) } else { (e0, self.dst_offset_secs, self.std_offset_secs, s0, self.dst_offset_secs, false) };
        if t_early >= ys_secs.saturating_add(2 * SECS_PER_DAY) && t_late <= ye_secs.saturating_sub(2 * SECS_PER_DAY) {
          if utc_secs >= t_early && utc_secs < t_late {
            return Some(OffsetSegment { start_utc: t_early, end_utc: t_late, offset: off_mid, prev_offset: off_before, next_offset: off_after, end_approx: false });
          }
          let before = utc_secs < t_early;
          if allow_approx && t_early >= ys_secs.saturating_add(9 * SECS_PER_DAY) && t_late <= ye_secs.saturating_sub(9 * SECS_PER_DAY) {
            return Some(if before {
              OffsetSegment { start_utc: ys_secs.saturating_sub(2 * SECS_PER_DAY), end_utc: t_early, offset: off_before, prev_offset: off_mid, next_offset: off_mid, end_approx: false }
            } else {
              OffsetSegment { start_utc: t_late, end_utc: ye_secs, offset: off_after, prev_offset: off_mid, next_offset: off_mid, end_approx: true }
            });
          }
          let (ys, ly) = Self::year_start_offset(year_start, leap, if before { -1 } else { 1 }, year)?;
          let (tr, off) = if before == early_is_start { (self.end, self.dst_offset_secs) } else { (self.start, self.std_offset_secs) };
          let adj_t = tr.utc_secs_in_year_with_start(ys, ly, off)?;
          let (start_utc, end_utc, offset) = if before { (adj_t, t_early, off_before) } else { (t_late, adj_t, off_after) };
          return Some(OffsetSegment { start_utc, end_utc, offset, prev_offset: off_mid, next_offset: off_mid, end_approx: false });
        }
      }
      self.segment_at_utc_slow(year, year_start, leap, s0, e0, utc_secs)
    }
    #[cold]
    fn segment_at_utc_slow(self, year: i64, year_start: i64, leap: bool, s0: i64, e0: i64, utc_secs: i64) -> Option<OffsetSegment> {
      let (yp_s, lp) = Self::year_start_offset(year_start, leap, -1, year)?;
      let (yn_s, ln) = Self::year_start_offset(year_start, leap, 1, year)?;
      let ((sp, ep), (sn, en)) = (self.pair_in_year(yp_s, lp)?, self.pair_in_year(yn_s, ln)?);
      let (so, doff) = (self.std_offset_secs, self.dst_offset_secs);
      let mut tr = [(sp, so, doff), (ep, doff, so), (s0, so, doff), (e0, doff, so), (sn, so, doff), (en, doff, so)];
      tr.sort_unstable_by_key(|&(t, _, _)| t);
      tr.windows(2).find(|w| w[0].0 < w[1].0 && utc_secs >= w[0].0 && utc_secs < w[1].0).map(|w| OffsetSegment {
        start_utc: w[0].0,
        end_utc: w[1].0,
        offset: w[0].2,
        prev_offset: w[0].1,
        next_offset: w[1].2,
        end_approx: false,
      })
    }
  }
  /// Timezone specification for [`CronSchedule`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  #[serde(remote = "Self")]
  pub enum CronTimeZone {
    /// Coordinated Universal Time (UTC+0, zero-overhead fast path).
    #[default]
    Utc,
    /// Fixed UTC offset in seconds within `MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS`.
    FixedOffset(i32),
    /// Annual DST rule evaluated analytically without external tzdb dependencies.
    Dst(DstRule),
  }
  impl_validated_serde!(CronTimeZone);
  impl CronTimeZone {
    /// Parses a built-in IANA zone name (e.g. `"America/New_York"`, `"Australia/Lord_Howe"`)
    /// or a POSIX TZ string (e.g. `"EST5EDT,M3.2.0,M11.1.0"`, `"CET-1CEST,M3.5.0,M10.5.0/3"`).
    pub fn parse(tz: &str) -> Result<Self, CronError> {
      ensure!(!tz.is_empty(), CronError("timezone string is empty".into()));
      ensure!(tz.len() <= MAX_TIMEZONE_BYTES, CronError(format!("timezone length {} exceeds maximum of {MAX_TIMEZONE_BYTES} bytes", tz.len())));
      ensure!(!tz.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()), CronError(format!("invalid whitespace or control character in timezone '{tz}'")));
      lookup_iana_zone(tz).map_or_else(|| parse_posix_tz(tz), Ok)
    }
    pub_methods!(
      /// Creates a validated fixed-offset timezone (returns [`Self::Utc`] when `utc_offset_secs == 0`).
      fixed_offset(utc_offset_secs: i32) -> Result<Self, CronError> => check_utc_offset(utc_offset_secs).map(|off| if off == 0 { Self::Utc } else { Self::FixedOffset(off) }),
      /// Validates and normalizes `self` (`FixedOffset(0)` -> `Utc`).
      validate(self) -> Result<Self, CronError> => match self { Self::Utc => Ok(Self::Utc), Self::FixedOffset(off) => Self::fixed_offset(off), Self::Dst(r) => r.validate().map(Self::Dst) },
      /// Returns the UTC offset in seconds active at `utc_secs`.
      offset_at_utc(&self, utc_secs: i64) -> i32 => match self { Self::Utc => 0, Self::FixedOffset(off) => *off, Self::Dst(rule) => rule.offset_at_utc(utc_secs) },
    );
    /// Wraps a validated [`DstRule`].
    pub const fn dst(rule: DstRule) -> Self {
      Self::Dst(rule)
    }
    pub_const_methods!(
      /// Returns the standard (non-DST) UTC offset in seconds.
      std_offset_secs(&self) -> i32 => match self { Self::Utc => 0, Self::FixedOffset(off) => *off, Self::Dst(rule) => rule.std_offset_secs },
    );
  }
  impl FromStr for CronTimeZone {
    type Err = CronError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
      Self::parse(s)
    }
  }
  def_fns!(const
    mwd(month: u8, week: u8, weekday: u8, hour: i32, min: i32) -> DstTransition => DstTransition::MonthWeekDay { month, week, weekday, time_secs: hour * 3600 + min * 60 },
    dst_rule_const(std_offset_secs: i32, dst_offset_secs: i32, start: DstTransition, end: DstTransition) -> CronTimeZone => CronTimeZone::Dst(DstRule { std_offset_secs, dst_offset_secs, start, end }),
  );
  fn lookup_iana_zone(name: &str) -> Option<CronTimeZone> {
    const NA: (DstTransition, DstTransition) = (mwd(3, 2, 0, 2, 0), mwd(11, 1, 0, 2, 0));
    const EU_WET: (DstTransition, DstTransition) = (mwd(3, 5, 0, 1, 0), mwd(10, 5, 0, 2, 0));
    const EU_CET: (DstTransition, DstTransition) = (mwd(3, 5, 0, 2, 0), mwd(10, 5, 0, 3, 0));
    const EU_EET: (DstTransition, DstTransition) = (mwd(3, 5, 0, 3, 0), mwd(10, 5, 0, 4, 0));
    const AU: (DstTransition, DstTransition) = (mwd(10, 1, 0, 2, 0), mwd(4, 1, 0, 3, 0));
    const NZ: (DstTransition, DstTransition) = (mwd(9, 5, 0, 2, 0), mwd(4, 1, 0, 3, 0));
    let dst = |s_m: i32, d_m: i32, (s, e)| dst_rule_const(s_m * 60, d_m * 60, s, e);
    let fix = |m: i32| CronTimeZone::FixedOffset(m * 60);
    Some(match name {
      "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z" => CronTimeZone::Utc,
      "Pacific/Honolulu" => fix(-600),
      "America/Phoenix" => fix(-420),
      "America/Sao_Paulo" | "America/Argentina/Buenos_Aires" => fix(-180),
      "Africa/Johannesburg" => fix(120),
      "Europe/Moscow" | "Europe/Istanbul" => fix(180),
      "Asia/Dubai" => fix(240),
      "Asia/Kolkata" | "Asia/Calcutta" => fix(330),
      "Asia/Kathmandu" => fix(345),
      "Asia/Bangkok" | "Asia/Jakarta" => fix(420),
      "Asia/Shanghai" | "Asia/Hong_Kong" | "Asia/Singapore" | "Asia/Taipei" | "Australia/Perth" => fix(480),
      "Asia/Tokyo" | "Asia/Seoul" => fix(540),
      "Australia/Darwin" => fix(570),
      "Australia/Brisbane" => fix(600),
      "America/Anchorage" => dst(-540, -480, NA),
      "America/Los_Angeles" | "America/Vancouver" => dst(-480, -420, NA),
      "America/Denver" | "America/Edmonton" => dst(-420, -360, NA),
      "America/Chicago" | "America/Winnipeg" => dst(-360, -300, NA),
      "America/New_York" | "America/Toronto" | "America/Detroit" => dst(-300, -240, NA),
      "America/Halifax" => dst(-240, -180, NA),
      "America/St_Johns" => dst(-210, -150, NA),
      "Europe/London" | "Europe/Lisbon" => dst(0, 60, EU_WET),
      "Europe/Dublin" => dst(60, 0, (mwd(10, 5, 0, 2, 0), mwd(3, 5, 0, 1, 0))),
      "Europe/Berlin" | "Europe/Paris" | "Europe/Amsterdam" | "Europe/Brussels" | "Europe/Madrid" | "Europe/Rome" | "Europe/Vienna" | "Europe/Zurich" | "Europe/Stockholm" | "Europe/Warsaw"
      | "Europe/Prague" => dst(60, 120, EU_CET),
      "Europe/Athens" | "Europe/Helsinki" | "Europe/Bucharest" | "Europe/Sofia" | "Europe/Kyiv" => dst(120, 180, EU_EET),
      "Australia/Adelaide" => dst(570, 630, AU),
      "Australia/Sydney" | "Australia/Melbourne" | "Australia/Hobart" | "Australia/Canberra" => dst(600, 660, AU),
      "Australia/Lord_Howe" => dst(630, 660, (mwd(10, 1, 0, 2, 0), mwd(4, 1, 0, 2, 0))),
      "Pacific/Auckland" => dst(720, 780, NZ),
      "Pacific/Chatham" => dst(765, 825, (mwd(9, 5, 0, 2, 45), mwd(4, 1, 0, 3, 45))),
      _ => return None,
    })
  }
  fn tz_err(msg: &str, full: &str) -> CronError {
    CronError(format!("{msg} in timezone '{full}'"))
  }
  fn parse_tz_abbr<'a>(s: &'a str, full: &str) -> Result<&'a str, CronError> {
    let bytes = s.as_bytes();
    if bytes.first() == Some(&b'<') {
      let end = bytes[1..].iter().position(|&b| b == b'>').ok_or_else(|| tz_err("invalid quoted timezone abbreviation", full))?;
      ensure!((3..=16).contains(&end) && bytes[1..1 + end].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-')), tz_err("invalid quoted timezone abbreviation", full));
      return Ok(&s[end + 2..]);
    }
    let i = bytes.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    (3..=16).contains(&i).then_some(&s[i..]).ok_or_else(|| CronError(format!("unknown or malformed timezone '{full}'")))
  }
  fn parse_uint_prefix<'a>(s: &'a str, max_digits: usize, full: &str) -> Result<(u32, &'a str), CronError> {
    let bytes = s.as_bytes();
    let len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    ensure!(len > 0 && len <= max_digits, tz_err("invalid numeric field", full));
    let val = bytes[..len].iter().try_fold(0u32, |acc, &b| acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))).ok_or_else(|| tz_err("numeric overflow", full))?;
    Ok((val, &s[len..]))
  }
  fn parse_hms_offset<'a>(s: &'a str, max_hour: u32, full: &str) -> Result<(i32, &'a str), CronError> {
    let (sign, rest) = if let Some(r) = s.strip_prefix('+') {
      (1i32, r)
    } else if let Some(r) = s.strip_prefix('-') {
      (-1, r)
    } else {
      (1, s)
    };
    let (h, mut rest) = parse_uint_prefix(rest, if max_hour >= 100 { 3 } else { 2 }, full)?;
    ensure!(h <= max_hour, tz_err("hour out of range", full));
    let (mut m, mut sec) = (0u32, 0u32);
    if let Some(r) = rest.strip_prefix(':') {
      (m, rest) = parse_uint_prefix(r, 2, full)?;
      ensure!(m <= 59, tz_err("minute out of range", full));
      if let Some(r2) = rest.strip_prefix(':') {
        (sec, rest) = parse_uint_prefix(r2, 2, full)?;
        ensure!(sec <= 59, tz_err("second out of range", full));
      }
    }
    let total = (h as i32).checked_mul(3600).and_then(|v| v.checked_add((m as i32) * 60 + sec as i32)).and_then(|v| v.checked_mul(sign)).ok_or_else(|| tz_err("offset overflow", full))?;
    Ok((total, rest))
  }
  fn parse_posix_transition<'a>(s: &'a str, full: &str) -> Result<(DstTransition, &'a str), CronError> {
    let (tr, rest) = if let Some(r) = s.strip_prefix('M') {
      let (mo, r) = parse_uint_prefix(r, 2, full)?;
      let (wk, r) = parse_uint_prefix(r.strip_prefix('.').ok_or_else(|| tz_err("malformed M-rule", full))?, 1, full)?;
      let (wd, r) = parse_uint_prefix(r.strip_prefix('.').ok_or_else(|| tz_err("malformed M-rule", full))?, 1, full)?;
      let (time_secs, r) = r.strip_prefix('/').map_or(Ok((DEFAULT_TRANSITION_TIME_SECS, r)), |x| parse_hms_offset(x, 167, full))?;
      (DstTransition::MonthWeekDay { month: mo as u8, week: wk as u8, weekday: wd as u8, time_secs }, r)
    } else {
      let (is_j1, r) = s.strip_prefix('J').map_or((false, s), |x| (true, x));
      let (d, r) = parse_uint_prefix(r, 3, full)?;
      let (time_secs, r) = r.strip_prefix('/').map_or(Ok((DEFAULT_TRANSITION_TIME_SECS, r)), |x| parse_hms_offset(x, 167, full))?;
      (if is_j1 { DstTransition::Julian1 { day: d as u16, time_secs } } else { DstTransition::Julian0 { day: d as u16, time_secs } }, r)
    };
    Ok((tr.validate()?, rest))
  }
  fn parse_posix_tz(tz: &str) -> Result<CronTimeZone, CronError> {
    let rest = parse_tz_abbr(tz, tz)?;
    ensure!(!rest.is_empty(), CronError(format!("unknown timezone '{tz}'")));
    let (posix_std_off, rest) = parse_hms_offset(rest, 24, tz)?;
    let std_utc_off = check_utc_offset(posix_std_off.checked_neg().ok_or_else(|| tz_err("offset overflow", tz))?)?;
    if rest.is_empty() {
      return CronTimeZone::fixed_offset(std_utc_off);
    }
    let rest = parse_tz_abbr(rest, tz)?;
    let (dst_utc_off, rest) = match rest.as_bytes().first() {
      Some(&b',') => (check_utc_offset(std_utc_off.checked_add(3600).ok_or_else(|| tz_err("DST offset overflow", tz))?)?, rest),
      Some(&b'+' | &b'-' | b'0'..=b'9') => {
        let (off, r) = parse_hms_offset(rest, 24, tz)?;
        (check_utc_offset(off.checked_neg().ok_or_else(|| tz_err("DST offset overflow", tz))?)?, r)
      }
      _ => return Err(tz_err("missing DST transition rules", tz)),
    };
    let (start, rest) = parse_posix_transition(rest.strip_prefix(',').ok_or_else(|| tz_err("expected ',' before DST start rule", tz))?, tz)?;
    let (end, rest) = parse_posix_transition(rest.strip_prefix(',').ok_or_else(|| tz_err("expected ',' before DST end rule", tz))?, tz)?;
    ensure!(rest.is_empty(), tz_err("unexpected trailing characters", tz));
    DstRule::new(std_utc_off, dst_utc_off, start, end).map(CronTimeZone::Dst)
  }
}
#[cfg(feature = "cron-tz")]
pub use tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
  uniform_recip: u64,
  second: u64,
  minute: u64,
  hour: u32,
  first_sod: u32,
  first_ms: u32,
  uniform_period: u32,
  dom: [u32; 3], // [exact, last_offsets, nearest_weekday]
  month: u16,
  dow: [u8; 2], // [exact, last]
  flags: u8,
  first_sec: u8,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
  dow_nth: u64,
  expression: ExprText,
}

#[inline]
const fn uniform_field_step(mask: u64, span: u32) -> Option<u32> {
  let count = mask.count_ones();
  ret_if!(count == 0 || !span.is_multiple_of(count), None);
  ret_if!(count == 1, Some(span));
  let (step, first) = (span / count, mask.trailing_zeros());
  ret_if!(first >= step, None);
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
#[inline]
const fn uniform_recip_for(p: u32) -> u64 {
  const fn calc(d: u32) -> u64 {
    (u64::MAX / d as u64).wrapping_add(1)
  }
  match p {
    0 | 1 | 86_400 => 0,
    60 => calc(60),
    300 => calc(300),
    600 => calc(600),
    900 => calc(900),
    1_800 => calc(1_800),
    3_600 => calc(3_600),
    7_200 => calc(7_200),
    14_400 => calc(14_400),
    21_600 => calc(21_600),
    43_200 => calc(43_200),
    _ => calc(p),
  }
}
#[inline(always)]
const fn fastmod_u32(n: u32, d: u32, recip: u64) -> u32 {
  let lowbits = recip.wrapping_mul(n as u64);
  (((lowbits as u128) * (d as u128)) >> 64) as u32
}
type PresetSpec = (u64, u64, u32, [u32; 3], u16, [u8; 2], u8);
#[inline]
fn lookup_preset(p: &str) -> Option<PresetSpec> {
  let b = p.as_bytes();
  let (name, vals) = match (b.first()?.to_ascii_lowercase(), b.len()) {
    (b'y', 6) => ("yearly", (1, 1, 1, [2, 0, 0], 2, [0, 0], DOW_WILD)),
    (b'a', 8) => ("annually", (1, 1, 1, [2, 0, 0], 2, [0, 0], DOW_WILD)),
    (b'm', 7) => ("monthly", (1, 1, 1, [2, 0, 0], ALL_MONTHS_MASK, [0, 0], DOW_WILD)),
    (b'w', 6) => ("weekly", (1, 1, 1, [0; 3], ALL_MONTHS_MASK, [1, 0], DOM_WILD)),
    (b'd', 5) => ("daily", (1, 1, 1, [0; 3], ALL_MONTHS_MASK, [0, 0], ALL_DAYS_WILD)),
    (b'm', 8) => ("midnight", (1, 1, 1, [0; 3], ALL_MONTHS_MASK, [0, 0], ALL_DAYS_WILD)),
    (b'h', 6) => ("hourly", (1, 1, ALL_24_MASK, [0; 3], ALL_MONTHS_MASK, [0, 0], ALL_DAYS_WILD)),
    _ => return None,
  };
  name.eq_ignore_ascii_case(p).then_some(vals)
}
#[inline]
fn split_cron_fields(expanded: &str) -> Result<(bool, [&str; 6]), CronError> {
  let bytes = expanded.as_bytes();
  let mut fields = [""; 6];
  let mut count = 0usize;
  let mut i = 0usize;
  while i < bytes.len() {
    let b = bytes[i];
    if b >= 0x80 {
      return split_cron_fields_unicode(expanded);
    }
    if b.is_ascii_whitespace() {
      i += 1;
      continue;
    }
    let start = i;
    while i < bytes.len() {
      let c = bytes[i];
      if c >= 0x80 {
        return split_cron_fields_unicode(expanded);
      }
      if c.is_ascii_whitespace() {
        break;
      }
      i += 1;
    }
    if count < 6 {
      fields[count] = &expanded[start..i];
    }
    count += 1;
  }
  match count {
    5 => Ok((true, ["0", fields[0], fields[1], fields[2], fields[3], fields[4]])),
    6 => Ok((false, fields)),
    _ => Err(CronError(format!("expected 5 or 6 cron fields, found {count}"))),
  }
}
#[cold]
fn split_cron_fields_unicode(expanded: &str) -> Result<(bool, [&str; 6]), CronError> {
  let mut it = expanded.split_whitespace();
  match std::array::from_fn::<_, 7, _>(|_| it.next()) {
    [Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _] => Ok((true, ["0", m, h, d, mo, dw])),
    [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), None] => Ok((false, [s, m, h, d, mo, dw])),
    _ => Err(CronError(format!("expected 5 or 6 cron fields, found {}", expanded.split_whitespace().count()))),
  }
}

impl CronSchedule {
  pub fn parse(expr: &str) -> Result<Self, CronError> {
    ensure!(expr.len() <= MAX_CRON_EXPR_BYTES, CronError(format!("cron expression length {} exceeds maximum of {MAX_CRON_EXPR_BYTES} bytes", expr.len())));
    let trimmed = expr.trim();
    ensure!(!trimmed.is_empty(), CronError("cron expression is empty".into()));
    let (second, minute, hour, dom, month, dow, dow_nth, mut flags) = if let Some(p) = trimmed.strip_prefix('@') {
      let (s, m, h, dm, mo, dw, fl) = lookup_preset(p).ok_or_else(|| CronError(format!("unknown cron preset: {trimmed}")))?;
      (s, m, h, dm, mo, dw, 0u64, fl)
    } else {
      let (five, [s, m, h, d, mo, dw]) = split_cron_fields(trimmed)?;
      let second = if five { 1 } else { parse_mask(s, F_SEC, 0, 59)? };
      let minute = parse_mask(m, F_MIN, 0, 59)?;
      let hour = parse_mask(h, F_HOUR, 0, 23)? as u32;
      let month = parse_mask(mo, F_MON, 1, 12)? as u16;
      let (dom, dom_flags) = parse_dom(d)?;
      let (dow, dow_nth, dow_flags) = parse_dow(dw)?;
      let flags = dom_flags | dow_flags;
      if flags & DOM_WILD == 0 && flags & DOW_WILD != 0 && (month & MONTHS_31_MASK) == 0 {
        ensure!(
          MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (flags & DOM_LW != 0 || ((dom[0] | dom[2]) & valid_days(md)) != 0 || (dom[1] & ((1u32 << md) - 1)) != 0)),
          CronError("cron month and day-of-month combination can never occur".into())
        );
      }
      (second, minute, hour, dom, month, dow, dow_nth, flags)
    };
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
    let (first_sec, first_min, first_hour) = (second.trailing_zeros() as u8, minute.trailing_zeros() as u8, hour.trailing_zeros() as u8);
    let first_ms = u32::from(first_min) * 60 + u32::from(first_sec);
    Ok(Self {
      uniform_recip: uniform_recip_for(uniform_period),
      second,
      minute,
      hour,
      first_sod: u32::from(first_hour) * 3600 + first_ms,
      first_ms,
      uniform_period,
      dom,
      month,
      dow,
      flags,
      first_sec,
      #[cfg(not(feature = "cron-tz"))]
      utc_offset_secs: 0,
      #[cfg(feature = "cron-tz")]
      timezone: CronTimeZone::Utc,
      #[cfg(feature = "cron-tz")]
      dst_policy: DstPolicy::default(),
      dow_nth,
      expression: ExprText::from_str_inline(trimmed),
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
  pub_methods!(
    #[cfg(feature = "cron-tz")] parse_with_timezone(expr: &str, timezone: CronTimeZone) -> Result<Self, CronError> => Self::parse(expr)?.with_timezone(timezone),
    #[cfg(feature = "cron-tz")] parse_in_timezone(expr: &str, tz: &str) -> Result<Self, CronError> => Self::parse_with_timezone(expr, CronTimeZone::parse(tz)?),
    #[cfg(feature = "cron-tz")] with_timezone(mut self, timezone: CronTimeZone) -> Result<Self, CronError> => { self.timezone = timezone.validate()?; Ok(self) },
    expression(&self) -> &str => self.expression.as_str(),
  );
  pub_const_methods!(mut #[cfg(feature = "cron-tz")] with_dst_policy(self, dst_policy: DstPolicy) -> Self => { self.dst_policy = dst_policy; self });
  pub_const_methods!(
    #[cfg(feature = "cron-tz")] timezone(&self) -> &CronTimeZone => &self.timezone,
    #[cfg(feature = "cron-tz")] dst_policy(&self) -> DstPolicy => self.dst_policy,
    #[cfg(feature = "cron-tz")] utc_offset_secs(&self) -> i32 => self.timezone.std_offset_secs(),
    #[cfg(not(feature = "cron-tz"))] utc_offset_secs(&self) -> i32 => self.utc_offset_secs,
  );
  #[inline]
  pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
    let next = after_unix_secs.checked_add(1)?;
    #[cfg(feature = "cron-tz")]
    match self.timezone {
      CronTimeZone::Utc => self.next_local_secs_at_or_after(next),
      CronTimeZone::FixedOffset(off) => self.next_local_secs_at_or_after(next.checked_add(i64::from(off))?)?.checked_sub(i64::from(off)),
      CronTimeZone::Dst(rule) => self.next_utc_secs_dst(next, rule),
    }
    #[cfg(not(feature = "cron-tz"))]
    if self.utc_offset_secs == 0 {
      self.next_local_secs_at_or_after(next)
    } else {
      let off = i64::from(self.utc_offset_secs);
      self.next_local_secs_at_or_after(next.checked_add(off)?)?.checked_sub(off)
    }
  }
  #[cfg(feature = "cron-tz")]
  fn next_utc_secs_dst(&self, mut cur_utc: i64, rule: DstRule) -> Option<i64> {
    let max_off = i64::from(rule.max_offset_secs());
    for _ in 0..MAX_DST_SEGMENT_STEPS {
      let mut seg = rule.segment_at_utc(cur_utc, true)?;
      let (off, prev_off, next_off) = (i64::from(seg.offset), i64::from(seg.prev_offset), i64::from(seg.next_offset));
      if cur_utc == seg.start_utc && off > prev_off && self.dst_policy.gap == DstGapPolicy::ShiftForward {
        let gap_end = seg.start_utc.checked_add(off)?;
        if self.next_local_secs_at_or_after(seg.start_utc.checked_add(prev_off)?).is_some_and(|c| c < gap_end) {
          return Some(seg.start_utc);
        }
      }
      let fold_second = self.dst_policy.fold == DstFoldPolicy::Second;
      let mut fold_start = if !seg.end_approx && next_off < off { Some(seg.end_utc.checked_sub(off - next_off)?) } else { None };
      if fold_second && fold_start.is_some_and(|s| cur_utc >= s) {
        cur_utc = seg.end_utc;
        continue;
      }
      let mut local_start = cur_utc.checked_add(off)?;
      if off < prev_off && cur_utc < seg.start_utc.checked_add(prev_off - off)? && self.dst_policy.fold == DstFoldPolicy::First {
        local_start = seg.start_utc.checked_add(prev_off)?;
      }
      let cand_local = self.next_local_secs_at_or_after(local_start)?;
      let cand_utc = cand_local.checked_sub(off)?;
      if cand_utc >= seg.end_utc && seg.end_approx {
        seg = rule.segment_at_utc(cur_utc, false)?;
        fold_start = if next_off < off { Some(seg.end_utc.checked_sub(off - next_off)?) } else { None };
      }
      if cand_utc < seg.end_utc {
        return if fold_second && fold_start.is_some_and(|s| cand_utc >= s) { cand_local.checked_sub(next_off) } else { Some(cand_utc) };
      }
      if next_off > off {
        if cand_local < seg.end_utc.checked_add(next_off)? {
          if self.dst_policy.gap == DstGapPolicy::ShiftForward {
            return Some(seg.end_utc);
          }
          cur_utc = seg.end_utc;
        } else {
          cur_utc = cand_local.checked_sub(max_off)?.max(seg.end_utc);
        }
      } else {
        cur_utc = seg.end_utc;
      }
    }
    None
  }
  #[inline]
  pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
    self.next_utc_secs_after(div_euclid_pos(after_unix_millis, 1_000))?.checked_mul(1_000)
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
    ret_if!((self.flags & FLAG_SINGLE_TOD) != 0, (sod <= self.first_sod).then(|| self.first_sod - sod));
    let p = self.uniform_period;
    if p != 0 && p < SECS_PER_DAY as u32 {
      ret_if!(sod <= self.first_sod, Some(self.first_sod - sod));
      let rem = fastmod_u32(sod - self.first_sod, p, self.uniform_recip);
      let delta = if rem == 0 { 0 } else { p - rem };
      return (sod + delta < SECS_PER_DAY as u32).then_some(delta);
    }
    let h = (sod / 3600) as u8;
    let rem = sod - u32::from(h) * 3600;
    let m = (rem / 60) as u8;
    self.next_hms_delta(sod, rem, h, m, (rem - u32::from(m) * 60) as u8)
  }
  #[inline]
  fn next_local_secs_at_or_after(&self, local_secs: i64) -> Option<i64> {
    if (self.flags & FLAG_ALL_WILD) != 0 {
      ret_if!((self.flags & FLAG_EVERY_SEC) != 0, Some(local_secs));
      let sod = if local_secs >= 0 { (local_secs as u64 % SECS_PER_DAY as u64) as u32 } else { local_secs.rem_euclid(SECS_PER_DAY) as u32 };
      let p = self.uniform_period;
      let delta = if p == SECS_PER_DAY as u32 {
        if sod <= self.first_sod { self.first_sod - sod } else { SECS_PER_DAY as u32 + self.first_sod - sod }
      } else if p != 0 {
        let n = if sod >= self.first_sod { sod - self.first_sod } else { sod + (SECS_PER_DAY as u32 - self.first_sod) };
        let rem = fastmod_u32(n, p, self.uniform_recip);
        if rem == 0 { 0 } else { p - rem }
      } else {
        self.next_sod_delta(sod).unwrap_or(SECS_PER_DAY as u32 + self.first_sod - sod)
      };
      return local_secs.checked_add(i64::from(delta));
    }
    self.next_local_secs_calendar(local_secs)
  }
  fn next_local_secs_calendar(&self, local_secs: i64) -> Option<i64> {
    let (days, sod) = if local_secs >= 0 {
      ((local_secs as u64 / SECS_PER_DAY as u64) as i64, (local_secs as u64 % SECS_PER_DAY as u64) as u32)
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
      let dm = if simple && dm >= (1u32 << 29) { dm & valid_days(days_in_month(y0, mon)) } else { dm };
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
    f.write_str(self.expression.as_str())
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
      expression: std::borrow::Cow::Borrowed(self.expression.as_str()),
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
const fn try_parse_small_uint(bytes: &[u8]) -> Option<u32> {
  match bytes {
    [a @ b'0'..=b'9'] => Some((*a - b'0') as u32),
    [a @ b'0'..=b'9', b @ b'0'..=b'9'] => Some((*a - b'0') as u32 * 10 + (*b - b'0') as u32),
    _ => None,
  }
}
#[inline]
const fn lookup_abbr(bytes: &[u8], is_dow: bool) -> Option<u32> {
  let &[a, b, c] = bytes else { return None };
  ret_if!(!(a.is_ascii_alphabetic() && b.is_ascii_alphabetic() && c.is_ascii_alphabetic()), None);
  let k = [a | 0x20, b | 0x20, c | 0x20];
  if is_dow {
    match k {
      [b's', b'u', b'n'] => Some(0),
      [b'm', b'o', b'n'] => Some(1),
      [b't', b'u', b'e'] => Some(2),
      [b'w', b'e', b'd'] => Some(3),
      [b't', b'h', b'u'] => Some(4),
      [b'f', b'r', b'i'] => Some(5),
      [b's', b'a', b't'] => Some(6),
      _ => None,
    }
  } else {
    match k {
      [b'j', b'a', b'n'] => Some(1),
      [b'f', b'e', b'b'] => Some(2),
      [b'm', b'a', b'r'] => Some(3),
      [b'a', b'p', b'r'] => Some(4),
      [b'm', b'a', b'y'] => Some(5),
      [b'j', b'u', b'n'] => Some(6),
      [b'j', b'u', b'l'] => Some(7),
      [b'a', b'u', b'g'] => Some(8),
      [b's', b'e', b'p'] => Some(9),
      [b'o', b'c', b't'] => Some(10),
      [b'n', b'o', b'v'] => Some(11),
      [b'd', b'e', b'c'] => Some(12),
      _ => None,
    }
  }
}
#[inline]
fn for_each_item(raw: &str, field: u8, mut f: impl FnMut(&str) -> Result<(), CronError>) -> Result<(), CronError> {
  if !raw.as_bytes().contains(&b',') {
    ensure!(!raw.is_empty(), CronError(format!("empty segment in {} field", field_name(field))));
    return f(raw);
  }
  for (idx, item) in raw.split(',').enumerate() {
    ensure!(idx < MAX_CRON_FIELD_SEGMENTS, CronError(format!("too many segments in {} field (max {MAX_CRON_FIELD_SEGMENTS})", field_name(field))));
    ensure!(!item.is_empty(), CronError(format!("empty segment in {} field", field_name(field))));
    f(item)?;
  }
  Ok(())
}
#[inline]
fn try_parse_simple_mask(bytes: &[u8], field: u8, min: u32, max: u32) -> Option<u64> {
  let is_dow = field == F_DOW;
  if let Some(v) = try_parse_small_uint(bytes)
    && v >= min
    && v <= max
  {
    return Some(1u64 << if is_dow { v % 7 } else { v });
  }
  if let [b'*', b'/', rest @ ..] = bytes
    && let Some(step) = try_parse_small_uint(rest)
    && step > 0
  {
    let cmax = if is_dow { 6 } else { max };
    ret_if!(min == 0 && step <= 60, Some(STEP_60_MASKS[step as usize] & ((1u64 << (cmax + 1)) - 1)));
    let (mut mask, mut v) = (0u64, min);
    while v <= cmax {
      mask |= 1u64 << v;
      v += step;
    }
    return Some(mask);
  }
  if let Some(pos) = bytes.iter().position(|&b| b == b'-' || b == b',') {
    let (l, r) = (&bytes[..pos], &bytes[pos + 1..]);
    if bytes[pos] == b'-' {
      let (a, b) = if let (Some(a), Some(b)) = (try_parse_small_uint(l), try_parse_small_uint(r)) {
        (a, b)
      } else if is_dow {
        (lookup_abbr(l, true)?, lookup_abbr(r, true)?)
      } else {
        return None;
      };
      let cmax = if is_dow { 6 } else { max };
      if a >= min && b >= min && a <= cmax && b <= cmax && a <= b {
        return Some(((1u64 << (b - a + 1)) - 1) << a);
      }
    } else if let (Some(a), Some(b)) = (try_parse_small_uint(l), try_parse_small_uint(r))
      && a >= min
      && b >= min
      && a <= max
      && b <= max
    {
      return Some((1u64 << if is_dow { a % 7 } else { a }) | (1u64 << if is_dow { b % 7 } else { b }));
    }
  }
  None
}
#[inline]
fn parse_dom(raw: &str) -> Result<([u32; 3], u8), CronError> {
  let bytes = raw.as_bytes();
  ret_if!(matches!(bytes, b"*" | b"?"), Ok(([0; 3], DOM_WILD)));
  if let Some(m) = try_parse_simple_mask(bytes, F_DOM, 1, 31) {
    return Ok(([m as u32, 0, 0], 0));
  }
  let (mut dom, mut flags) = ([0u32; 3], 0u8);
  for_each_item(raw, F_DOM, |item| {
    match item.as_bytes() {
      [b'L' | b'l'] => dom[1] |= 1,
      [b'L' | b'l', b'W' | b'w'] => flags |= DOM_LW,
      [b'L' | b'l', b'-', _, ..] => dom[1] |= 1u32 << parse_range(&item[2..], F_DOM, item, 1, 30, "day-of-month L offset")?,
      [.., b'W' | b'w'] => dom[2] |= 1u32 << parse_range(&item[..item.len() - 1], F_DOM, item, 1, 31, "day-of-month")?,
      b => dom[0] |= try_parse_simple_mask(b, F_DOM, 1, 31).map_or_else(|| parse_mask_item(item, F_DOM, 1, 31), Ok)? as u32,
    }
    Ok(())
  })?;
  Ok((dom, flags))
}
#[inline]
fn parse_dow(raw: &str) -> Result<([u8; 2], u64, u8), CronError> {
  let bytes = raw.as_bytes();
  ret_if!(matches!(bytes, b"*" | b"?"), Ok(([0; 2], 0, DOW_WILD)));
  if let Some(m) = try_parse_simple_mask(bytes, F_DOW, 0, 7) {
    return Ok(([m as u8, 0], 0, 0));
  }
  let (mut dow, mut nth) = ([0u8; 2], 0u64);
  for_each_item(raw, F_DOW, |item| {
    if let Some((l, r)) = item.split_once('#') {
      ensure!(!l.is_empty() && !r.is_empty() && !r.contains('#'), CronError(format!("invalid token '{item}' in day-of-week field")));
      let w = parse_val(l, F_DOW, 0, 7)? % 7;
      nth |= 1u64 << ((parse_range(r, F_DOW, item, 1, 5, "day-of-week # occurrence")? - 1) * 7 + w);
    } else if matches!(item.as_bytes(), [_, .., b'L' | b'l']) {
      dow[1] |= 1u8 << (parse_val(&item[..item.len() - 1], F_DOW, 0, 7)? % 7);
    } else {
      dow[0] |= parse_mask_item(item, F_DOW, 0, 7)? as u8;
    }
    Ok(())
  })?;
  Ok((dow, nth, 0))
}
#[inline]
fn parse_mask(raw: &str, field: u8, min: u32, max: u32) -> Result<u64, CronError> {
  let bytes = raw.as_bytes();
  ret_if!(bytes == b"*", Ok(((1u64 << (max - min + 1)) - 1) << min));
  if let Some(m) = try_parse_simple_mask(bytes, field, min, max) {
    return Ok(m);
  }
  let mut mask = 0u64;
  for_each_item(raw, field, |it| {
    mask |= parse_mask_item(it, field, min, max)?;
    Ok(())
  })?;
  Ok(mask)
}
fn parse_mask_item(item: &str, field: u8, min: u32, max: u32) -> Result<u64, CronError> {
  let is_dow = field == F_DOW;
  let cmax = if is_dow { 6 } else { max };
  let (base, step) = match item.split_once('/') {
    Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => match parse_u32(r, field, item)? {
      0 => return Err(CronError(format!("step value must be > 0 in {} field", field_name(field)))),
      s => (l, Some(s)),
    },
    Some(_) => return Err(CronError(format!("invalid token '{item}' in {} field", field_name(field)))),
    None => (item, None),
  };
  let (start, end) = match base.split_once('-') {
    None if base == "*" => (min, cmax),
    Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => (parse_val(a, field, min, max)?, parse_val(b, field, min, max)?),
    Some(_) => return Err(CronError(format!("invalid token '{item}' in {} field", field_name(field)))),
    None => {
      let a = parse_val(base, field, min, max)?;
      (a, if step.is_none() || (is_dow && a == 7) { a } else { cmax })
    }
  };
  let step = step.unwrap_or(1);
  if step == 1 && start <= end {
    return Ok(if is_dow && end == 7 { (if start < 7 { ((1u64 << (7 - start)) - 1) << start } else { 0 }) | 1 } else { ((1u64 << (end - start + 1)) - 1) << start });
  }
  let (mut mask, first_len, total, mut off) = if start <= end {
    (0u64, end - start + 1, end - start + 1, 0u32)
  } else {
    let fl = cmax.saturating_add(1).saturating_sub(start);
    (0u64, fl, fl + (end - min + 1), 0u32)
  };
  while off < total {
    let v = if off < first_len { start + off } else { min + (off - first_len) };
    mask |= 1u64 << if is_dow { v % 7 } else { v };
    let Some(n) = off.checked_add(step) else { break };
    off = n;
  }
  Ok(mask)
}
#[inline]
fn parse_val(tok: &str, field: u8, min: u32, max: u32) -> Result<u32, CronError> {
  if matches!(field, F_DOW | F_MON)
    && let Some(v) = lookup_abbr(tok.as_bytes(), field == F_DOW)
  {
    return Ok(v);
  }
  parse_range(tok, field, tok, min, max, field_name(field))
}
#[inline]
fn parse_range(s: &str, field: u8, full: &str, min: u32, max: u32, label: &str) -> Result<u32, CronError> {
  let v = parse_u32(s, field, full)?;
  (v >= min && v <= max).then_some(v).ok_or_else(|| CronError(format!("value {v} out of range for {label} ({min}..={max})")))
}
#[inline]
fn parse_u32(s: &str, field: u8, full: &str) -> Result<u32, CronError> {
  let bytes = s.as_bytes();
  if let Some(v) = try_parse_small_uint(bytes) {
    return Ok(v);
  }
  let err = || CronError(format!("invalid token '{full}' in {} field", field_name(field)));
  ensure!(!bytes.is_empty(), err());
  bytes.iter().try_fold(0u32, |val, &b| {
    let d = b.wrapping_sub(b'0');
    (d <= 9).then(|| val.checked_mul(10)?.checked_add(u32::from(d))).flatten().ok_or_else(err)
  })
}
def_fns!(
  #[inline] div_euclid_pos(v: i64, d: i64) -> i64 => if v >= 0 { (v as u64 / d as u64) as i64 } else { v.div_euclid(d) },
  #[inline] dow_from_days(days: i64) -> u8 => if days >= -4 { (((days + 4) as u64) % 7) as u8 } else { (days + 4).rem_euclid(7) as u8 },
  #[inline] rot7(dw: u8, first: u8) -> u32 => u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F),
  #[inline] dow_days(first: u8, valid: u32, dw: u8) -> u32 => { let r = rot7(dw, first); ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid },
  #[inline(always)] next_bit(mask: u64, from: u8) -> Option<u8> => { let s = mask >> from; (s != 0).then(|| from + s.trailing_zeros() as u8) },
  #[inline] compose_secs_sod(days: i64, sod: u32) -> Option<i64> => days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(sod)),
);
def_fns!(const
  #[inline] is_leap_year(y: i64) -> bool => (y & 3) == 0 && (y % 100 != 0 || y % 400 == 0),
  #[inline] valid_days(dim: u8) -> u32 => ((1u64 << (dim as u32 + 1)) - 2) as u32,
  #[cfg(feature = "cron-tz")]
  #[inline] days_in_month_leap(leap: bool, m: u8) -> u8 => match m { 2 => 28 + leap as u8, 1..=12 => MAX_D[(m - 1) as usize], _ => 0 },
  #[inline] days_in_month(y: i64, m: u8) -> u8 => match m { 2 => 28 + is_leap_year(y) as u8, 1..=12 => MAX_D[(m - 1) as usize], _ => 0 },
);
