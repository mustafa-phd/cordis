//! Zero-dependency TZif v2/v3 and POSIX timezone parser (WASM-compatible).
mod tzif;
use crate::civil_from_days;
use crate::cron::{CUM_DAYS, CronError, MAX_TIMEZONE_BYTES, SECS_PER_DAY, check_utc_offset, cron_err, days_in_month_leap, de_bounded_string, div_euclid_pos, dow_from_days, is_leap_year};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{borrow::Cow, fmt, str::FromStr};
pub use tzif::IanaZone;
#[cfg(not(target_arch = "wasm32"))]
use tzif::load_cached_iana;
use tzif::validate_iana_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DstGapPolicy {
  #[default]
  ShiftForward,
  Skip,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DstFoldPolicy {
  #[default]
  First,
  Second,
  Both,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DstPolicy {
  pub gap: DstGapPolicy,
  pub fold: DstFoldPolicy,
}
impl DstPolicy {
  pub const fn new(gap: DstGapPolicy, fold: DstFoldPolicy) -> Self {
    Self { gap, fold }
  }
  pub const fn with_gap(self, gap: DstGapPolicy) -> Self {
    Self { gap, ..self }
  }
  pub const fn with_fold(self, fold: DstFoldPolicy) -> Self {
    Self { fold, ..self }
  }
}
macro_rules! impl_validated_serde {
  ($($ty:ty),+ $(,)?) => {
    $(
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
    )+
  };
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub enum DstTransition {
  MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 },
  Julian1 { day: u16, time_secs: i32 },
  Julian0 { day: u16, time_secs: i32 },
}
fn check_range<T: PartialOrd + fmt::Display>(val: T, min: T, max: T, label: &str) -> Result<(), CronError> {
  (val >= min && val <= max).then_some(()).ok_or_else(|| cron_err(format!("DST transition {label} {val} out of range ({min}..={max})")))
}
impl DstTransition {
  fn validate(self) -> Result<Self, CronError> {
    let t = match self {
      Self::MonthWeekDay { month, week, weekday, time_secs } => (check_range(month, 1, 12, "month")?, check_range(week, 1, 5, "week")?, check_range(weekday, 0, 6, "weekday")?, time_secs).3,
      Self::Julian1 { day, time_secs } => (check_range(day, 1, 365, "Julian day")?, time_secs).1,
      Self::Julian0 { day, time_secs } => (check_range(day, 0, 365, "zero-based Julian day")?, time_secs).1,
    };
    (-604_799..=604_799).contains(&t).then_some(self).ok_or_else(|| cron_err(format!("DST transition time {t}s out of range")))
  }
  #[inline]
  fn utc_secs_in_year_with_start(self, year_start: i64, leap: bool, before_offset_secs: i32) -> Option<i64> {
    let (days, time_secs) = match self {
      Self::MonthWeekDay { month, week, weekday, time_secs } => {
        let ms = year_start.checked_add(i64::from(CUM_DAYS[usize::from(leap)][usize::from(month - 1)]))?;
        let first_occ = 1 + (weekday + 7 - dow_from_days(ms)) % 7;
        let day = if week == 5 { first_occ + if days_in_month_leap(leap, month) - first_occ >= 28 { 28 } else { 21 } } else { first_occ + (week - 1) * 7 };
        (ms.checked_add(i64::from(day - 1))?, time_secs)
      }
      Self::Julian1 { day, time_secs } => (year_start.checked_add(i64::from(day - 1) + i64::from(leap && day >= 60))?, time_secs),
      Self::Julian0 { day, time_secs } => (year_start.checked_add(i64::from(day))?, time_secs),
    };
    days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(time_secs))?.checked_sub(i64::from(before_offset_secs))
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct DstRule {
  std_offset_secs: i32,
  dst_offset_secs: i32,
  start: DstTransition,
  end: DstTransition,
}
impl_validated_serde!(DstTransition, DstRule);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalResolution {
  Skipped,
  Single(i64),
  Double(i64, i64),
}
impl LocalResolution {
  #[inline]
  pub(crate) const fn first_at_or_after(self, target: i64) -> Option<i64> {
    match self {
      Self::Skipped => None,
      Self::Single(ts) => {
        if ts >= target {
          Some(ts)
        } else {
          None
        }
      }
      Self::Double(t1, t2) => {
        if t1 >= target {
          Some(t1)
        } else if t2 >= target {
          Some(t2)
        } else {
          None
        }
      }
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OffsetSegment {
  pub(crate) start_utc: i64,
  pub(crate) end_utc: i64,
  pub(crate) prev_start_utc: i64,
  pub(crate) next_end_utc: i64,
  pub(crate) offset_secs: i32,
  pub(crate) prev_offset_secs: i32,
  pub(crate) next_offset_secs: i32,
}
impl OffsetSegment {
  #[inline]
  pub(super) const fn new(start_utc: i64, end_utc: i64, offset_secs: i32, prev_offset_secs: i32, next_offset_secs: i32) -> Self {
    Self { start_utc, end_utc, prev_start_utc: start_utc, next_end_utc: end_utc, offset_secs, prev_offset_secs, next_offset_secs }
  }
  #[inline]
  pub(super) const fn with_adjacent_bounds(mut self, prev_start_utc: i64, next_end_utc: i64) -> Self {
    self.prev_start_utc = prev_start_utc;
    self.next_end_utc = next_end_utc;
    self
  }
}
struct YearTransitions {
  first: i64,
  second: i64,
  in_off: i32,
  out_off: i32,
  first_tr: DstTransition,
  second_tr: DstTransition,
}
#[derive(Clone, Copy)]
struct YearPair {
  year: i64,
  year_start_day: i64,
  is_leap: bool,
  dst_start_utc: i64,
  dst_end_utc: i64,
}

impl DstRule {
  pub fn new(std_offset_secs: i32, dst_offset_secs: i32, start: DstTransition, end: DstTransition) -> Result<Self, CronError> {
    let (std_offset_secs, dst_offset_secs) = (check_utc_offset(std_offset_secs)?, check_utc_offset(dst_offset_secs)?);
    ensure!(std_offset_secs != dst_offset_secs, cron_err("DST offset must differ from standard offset".into()));
    let (start, end) = (start.validate()?, end.validate()?);
    ensure!(start != end, cron_err("DST start and end transitions cannot be identical".into()));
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
  pub const fn max_offset_secs(&self) -> i32 {
    if self.std_offset_secs > self.dst_offset_secs { self.std_offset_secs } else { self.dst_offset_secs }
  }
  #[inline]
  fn is_well_separated(ys0: i64, l0: bool, s0: i64, e0: i64) -> bool {
    const MARGIN: i64 = 10 * SECS_PER_DAY;
    const MIN_GAP: i64 = 15 * SECS_PER_DAY;
    let Some(y0_sec) = ys0.checked_mul(SECS_PER_DAY) else { return false };
    let Some(y1_sec) = y0_sec.checked_add((365 + i64::from(l0)) * SECS_PER_DAY) else { return false };
    let Some(lo) = y0_sec.checked_add(MARGIN) else { return false };
    let Some(hi) = y1_sec.checked_sub(MARGIN) else { return false };
    s0 >= lo && s0 <= hi && e0 >= lo && e0 <= hi && (e0 - s0).abs() > MIN_GAP
  }
  #[inline]
  fn year_pair(self, utc_secs: i64) -> Option<YearPair> {
    let days = div_euclid_pos(utc_secs, SECS_PER_DAY);
    let (year, mon, day) = civil_from_days(days);
    let is_leap = is_leap_year(year);
    let year_start_day = days - i64::from(CUM_DAYS[usize::from(is_leap)][usize::from(mon - 1)]) - i64::from(day - 1);
    let (dst_start_utc, dst_end_utc) = self.pair_in_year(year_start_day, is_leap)?;
    Some(YearPair { year, year_start_day, is_leap, dst_start_utc, dst_end_utc })
  }
  pub fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    let Some(YearPair { year, year_start_day: ys0, is_leap: l0, dst_start_utc: s0, dst_end_utc: e0 }) = self.year_pair(utc_secs) else {
      return self.std_offset_secs;
    };
    if Self::is_well_separated(ys0, l0, s0, e0) {
      return if s0 < e0 {
        if utc_secs >= s0 && utc_secs < e0 { self.dst_offset_secs } else { self.std_offset_secs }
      } else if utc_secs >= e0 && utc_secs < s0 {
        self.std_offset_secs
      } else {
        self.dst_offset_secs
      };
    }
    self.segment_at_utc_slow(utc_secs, year, ys0, l0, (s0, e0)).map_or(self.std_offset_secs, |seg| seg.offset_secs)
  }
  #[inline]
  fn pair_in_year(self, year_start: i64, leap: bool) -> Option<(i64, i64)> {
    Some((self.start.utc_secs_in_year_with_start(year_start, leap, self.std_offset_secs)?, self.end.utc_secs_in_year_with_start(year_start, leap, self.dst_offset_secs)?))
  }
  #[inline]
  fn segment_from_intervals(intervals: [(i64, i64); 5], utc_secs: i64, in_off: i32, out_off: i32) -> Option<OffsetSegment> {
    let mut merged = [(0i64, 0i64); 5];
    let mut len = 0usize;
    for (a, b) in intervals {
      if a >= b {
        continue;
      }
      if len > 0 && merged[len - 1].1 >= a {
        merged[len - 1].1 = merged[len - 1].1.max(b);
      } else {
        merged[len] = (a, b);
        len += 1;
      }
    }
    if len == 0 {
      let (a, b) = (intervals[0].0, intervals[4].1);
      return (a < b && utc_secs >= a && utc_secs < b).then_some(OffsetSegment::new(a, b, out_off, out_off, out_off));
    }
    if utc_secs >= intervals[0].1 && utc_secs < merged[0].0 {
      return Some(OffsetSegment::new(intervals[0].1, merged[0].0, out_off, out_off, in_off));
    }
    let merged_prev = intervals[0].1 >= intervals[1].0;
    let merged_next = intervals[3].1 >= intervals[4].0;
    for i in 0..len {
      let (a, b) = merged[i];
      if utc_secs >= a && utc_secs < b {
        let prev_off = if i == 0 && merged_prev { in_off } else { out_off };
        let next_off = if i + 1 == len && merged_next { in_off } else { out_off };
        return Some(OffsetSegment::new(a, b, in_off, prev_off, next_off));
      }
      if i + 1 < len && utc_secs >= b && utc_secs < merged[i + 1].0 {
        return Some(OffsetSegment::new(b, merged[i + 1].0, out_off, in_off, in_off));
      }
    }
    if utc_secs >= merged[len - 1].1 && utc_secs < intervals[4].0 {
      return Some(OffsetSegment::new(merged[len - 1].1, intervals[4].0, out_off, in_off, out_off));
    }
    None
  }
  #[inline]
  pub(crate) fn segment_at_utc(self, utc_secs: i64) -> Option<OffsetSegment> {
    let YearPair { year, year_start_day: ys0, is_leap: l0, dst_start_utc: s0, dst_end_utc: e0 } = self.year_pair(utc_secs)?;
    if Self::is_well_separated(ys0, l0, s0, e0) {
      let (so, doff) = (self.std_offset_secs, self.dst_offset_secs);
      let tr = if s0 < e0 {
        YearTransitions { first: s0, second: e0, in_off: doff, out_off: so, first_tr: self.start, second_tr: self.end }
      } else {
        YearTransitions { first: e0, second: s0, in_off: so, out_off: doff, first_tr: self.end, second_tr: self.start }
      };
      if utc_secs < tr.first {
        let lm1 = is_leap_year(year.checked_sub(1)?);
        let ysm1 = ys0.checked_sub(365 + i64::from(lm1))?;
        let prev_end = tr.second_tr.utc_secs_in_year_with_start(ysm1, lm1, tr.in_off)?;
        return Some(OffsetSegment::new(prev_end, tr.first, tr.out_off, tr.in_off, tr.in_off).with_adjacent_bounds(prev_end.saturating_sub(SECS_PER_DAY), tr.second));
      }
      if utc_secs < tr.second {
        return Some(OffsetSegment::new(tr.first, tr.second, tr.in_off, tr.out_off, tr.out_off).with_adjacent_bounds(tr.first.saturating_sub(SECS_PER_DAY), tr.second.saturating_add(SECS_PER_DAY)));
      }
      let lp1 = is_leap_year(year.checked_add(1)?);
      let ysp1 = ys0.checked_add(365 + i64::from(l0))?;
      let next_start = tr.first_tr.utc_secs_in_year_with_start(ysp1, lp1, tr.out_off)?;
      return Some(OffsetSegment::new(tr.second, next_start, tr.out_off, tr.in_off, tr.in_off).with_adjacent_bounds(tr.first, next_start.saturating_add(SECS_PER_DAY)));
    }
    self.segment_at_utc_slow(utc_secs, year, ys0, l0, (s0, e0))
  }
  #[cold]
  fn segment_at_utc_slow(self, utc_secs: i64, year: i64, ys0: i64, l0: bool, pair0: (i64, i64)) -> Option<OffsetSegment> {
    let (lm2, lm1, lp1, lp2) = (is_leap_year(year.checked_sub(2)?), is_leap_year(year.checked_sub(1)?), is_leap_year(year.checked_add(1)?), is_leap_year(year.checked_add(2)?));
    let ysm1 = ys0.checked_sub(365 + i64::from(lm1))?;
    let ysm2 = ysm1.checked_sub(365 + i64::from(lm2))?;
    let ysp1 = ys0.checked_add(365 + i64::from(l0))?;
    let ysp2 = ysp1.checked_add(365 + i64::from(lp1))?;
    let pairs = [self.pair_in_year(ysm2, lm2)?, self.pair_in_year(ysm1, lm1)?, pair0, self.pair_in_year(ysp1, lp1)?, self.pair_in_year(ysp2, lp2)?];
    let (so, doff) = (self.std_offset_secs, self.dst_offset_secs);
    if pairs.iter().all(|&(s, e)| s <= e) {
      return Self::segment_from_intervals(pairs, utc_secs, doff, so);
    }
    if pairs.iter().all(|&(s, e)| e <= s) {
      return Self::segment_from_intervals(pairs.map(|(s, e)| (e, s)), utc_secs, so, doff);
    }
    let mut tr =
      [(pairs[0].0, doff), (pairs[0].1, so), (pairs[1].0, doff), (pairs[1].1, so), (pairs[2].0, doff), (pairs[2].1, so), (pairs[3].0, doff), (pairs[3].1, so), (pairs[4].0, doff), (pairs[4].1, so)];
    tr.sort_unstable_by_key(|&(t, _)| t);
    let (min_t, max_t) = (tr[0].0, tr[9].0);
    let mut col = [(0i64, 0i32); 10];
    let (mut len, mut i) = (0usize, 0usize);
    while i < tr.len() {
      let t = tr[i].0;
      let (mut has_so, mut has_doff) = (false, false);
      while i < tr.len() && tr[i].0 == t {
        if tr[i].1 == so {
          has_so = true;
        } else {
          has_doff = true;
        }
        i += 1;
      }
      let eff = match (has_so, has_doff) {
        (true, false) => so,
        (false, true) => doff,
        _ => continue,
      };
      if len == 0 || col[len - 1].1 != eff {
        col[len] = (t, eff);
        len += 1;
      }
    }
    if len == 0 {
      return (min_t < max_t && utc_secs >= min_t && utc_secs < max_t).then_some(OffsetSegment::new(min_t, max_t, so, so, so));
    }
    let other = |o: i32| if o == so { doff } else { so };
    if utc_secs < col[0].0 {
      let off = other(col[0].1);
      return (utc_secs >= min_t).then_some(OffsetSegment::new(min_t, col[0].0, off, off, col[0].1));
    }
    for k in 0..len - 1 {
      if utc_secs >= col[k].0 && utc_secs < col[k + 1].0 {
        let off = col[k].1;
        let prev_off = if k > 0 { col[k - 1].1 } else { other(off) };
        return Some(OffsetSegment::new(col[k].0, col[k + 1].0, off, prev_off, col[k + 1].1));
      }
    }
    if utc_secs >= col[len - 1].0 && utc_secs < max_t {
      let off = col[len - 1].1;
      let prev_off = if len >= 2 { col[len - 2].1 } else { other(off) };
      return Some(OffsetSegment::new(col[len - 1].0, max_t, off, prev_off, off));
    }
    None
  }
  fn validate(self) -> Result<Self, CronError> {
    Self::new(self.std_offset_secs, self.dst_offset_secs, self.start, self.end)
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CronTimeZone {
  #[default]
  Utc,
  FixedOffset(i32),
  Dst(DstRule),
  Iana(IanaZone),
}
#[derive(Serialize, Deserialize)]
enum WireTimeZone<'a> {
  Utc,
  FixedOffset(i32),
  Dst(DstRule),
  Iana(#[serde(deserialize_with = "de_bounded_string::<MAX_TIMEZONE_BYTES, _, _>")] Cow<'a, str>),
}
impl Serialize for CronTimeZone {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    match self {
      Self::Utc => WireTimeZone::Utc,
      Self::FixedOffset(off) => WireTimeZone::FixedOffset(*off),
      Self::Dst(rule) => WireTimeZone::Dst(*rule),
      Self::Iana(tz) => WireTimeZone::Iana(Cow::Borrowed(tz.name())),
    }
    .serialize(s)
  }
}
impl<'de> Deserialize<'de> for CronTimeZone {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    match WireTimeZone::deserialize(d)? {
      WireTimeZone::Utc => Ok(Self::Utc),
      WireTimeZone::FixedOffset(off) => Self::fixed_offset(off).map_err(serde::de::Error::custom),
      WireTimeZone::Dst(rule) => rule.validate().map(Self::Dst).map_err(serde::de::Error::custom),
      WireTimeZone::Iana(name) => Self::resolve_iana(&name).map_err(serde::de::Error::custom),
    }
  }
}
#[inline]
fn is_utc_alias(s: &str) -> bool {
  matches!(s, "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z")
}
impl CronTimeZone {
  fn resolve_iana(name: &str) -> Result<Self, CronError> {
    ret_if!(is_utc_alias(name), Ok(Self::Utc));
    ensure!(validate_iana_name(name), cron_err(format!("invalid IANA timezone name '{name}'")));
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(tz) = load_cached_iana(name)? {
      return Ok(tz);
    }
    lookup_iana_zone(name).ok_or_else(|| cron_err(format!("unknown timezone '{name}'")))
  }
  pub fn parse(tz: &str) -> Result<Self, CronError> {
    ensure!(!tz.is_empty(), cron_err("timezone string is empty".into()));
    ensure!(tz.len() <= MAX_TIMEZONE_BYTES, cron_err(format!("timezone length {} exceeds maximum of {MAX_TIMEZONE_BYTES} bytes", tz.len())));
    ensure!(!tz.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()), cron_err(format!("invalid whitespace or control character in timezone '{tz}'")));
    ret_if!(is_utc_alias(tz), Ok(Self::Utc));
    if validate_iana_name(tz) {
      return Self::resolve_iana(tz);
    }
    parse_posix_tz(tz)
  }
  pub fn fixed_offset(utc_offset_secs: i32) -> Result<Self, CronError> {
    check_utc_offset(utc_offset_secs).map(|off| if off == 0 { Self::Utc } else { Self::FixedOffset(off) })
  }
  pub fn validate(self) -> Result<Self, CronError> {
    match self {
      Self::Utc => Ok(Self::Utc),
      Self::FixedOffset(off) => Self::fixed_offset(off),
      Self::Dst(r) => r.validate().map(Self::Dst),
      Self::Iana(tz) => Ok(Self::Iana(tz)),
    }
  }
  pub fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    match self {
      Self::Utc => 0,
      Self::FixedOffset(off) => *off,
      Self::Dst(rule) => rule.offset_at_utc(utc_secs),
      Self::Iana(tz) => tz.0.offset_at_utc(utc_secs),
    }
  }
  fn segment_at_utc(&self, utc_secs: i64) -> Option<OffsetSegment> {
    match self {
      Self::Utc | Self::FixedOffset(_) => None,
      Self::Dst(rule) => rule.segment_at_utc(utc_secs),
      Self::Iana(tz) => tz.segment_at_utc(utc_secs),
    }
  }
  #[inline]
  pub(crate) fn segment_at_utc_cached(&self, utc_secs: i64, cache: &mut Option<OffsetSegment>) -> Option<OffsetSegment> {
    match self {
      Self::Utc | Self::FixedOffset(_) => None,
      Self::Dst(_) | Self::Iana(_) => {
        if let Some(seg) = *cache
          && utc_secs >= seg.start_utc
          && utc_secs < seg.end_utc
        {
          return Some(seg);
        }
        let seg = self.segment_at_utc(utc_secs)?;
        *cache = Some(seg);
        Some(seg)
      }
    }
  }
  pub const fn dst(rule: DstRule) -> Self {
    Self::Dst(rule)
  }
  pub fn std_offset_secs(&self) -> i32 {
    match self {
      Self::Utc => 0,
      Self::FixedOffset(off) => *off,
      Self::Dst(rule) => rule.std_offset_secs,
      Self::Iana(tz) => tz.0.std_offset_secs,
    }
  }
  #[inline]
  fn resolve_fold_ms(first_utc_secs: i64, second_utc_secs: i64, subsec_ms: i128, fold: DstFoldPolicy) -> Option<LocalResolution> {
    let to_ms = |u: i64| i64::try_from(i128::from(u) * 1_000 + subsec_ms).ok();
    match fold {
      DstFoldPolicy::First => to_ms(first_utc_secs).map(LocalResolution::Single),
      DstFoldPolicy::Second => to_ms(second_utc_secs).map(LocalResolution::Single),
      DstFoldPolicy::Both => Some(LocalResolution::Double(to_ms(first_utc_secs)?, to_ms(second_utc_secs)?)),
    }
  }
  #[inline]
  fn resolve_gap_ms(transition_utc_secs: i64, gap: DstGapPolicy) -> Option<LocalResolution> {
    match gap {
      DstGapPolicy::ShiftForward => i64::try_from(i128::from(transition_utc_secs) * 1_000).ok().map(LocalResolution::Single),
      DstGapPolicy::Skip => Some(LocalResolution::Skipped),
    }
  }
  /// Resolves a local civil timestamp (milliseconds since 1970-01-01T00:00:00 local) to UTC epoch
  /// milliseconds using a cached [`OffsetSegment`] and [`DstPolicy`].
  ///
  /// Returns `None` only on arithmetic overflow; DST gaps under [`DstGapPolicy::Skip`] return
  /// `Some(LocalResolution::Skipped)`.
  pub(crate) fn resolve_local_ms_cached(&self, local_ms: i128, policy: DstPolicy, seg_cache: &mut Option<OffsetSegment>) -> Option<LocalResolution> {
    match self {
      Self::Utc => i64::try_from(local_ms).ok().map(LocalResolution::Single),
      Self::FixedOffset(off) => i64::try_from(local_ms - i128::from(*off) * 1_000).ok().map(LocalResolution::Single),
      Self::Dst(_) | Self::Iana(_) => {
        let local_secs_128 = local_ms.div_euclid(1_000);
        let subsec_ms = local_ms.rem_euclid(1_000);
        let init_off = seg_cache.map_or_else(|| self.std_offset_secs(), |seg| seg.offset_secs);
        let mut guess_utc = i64::try_from(local_secs_128 - i128::from(init_off)).ok()?;
        for _ in 0..8 {
          let seg = self.segment_at_utc_cached(guess_utc, seg_cache)?;
          let (off, prev_off, next_off) = (i128::from(seg.offset_secs), i128::from(seg.prev_offset_secs), i128::from(seg.next_offset_secs));
          let seg_local_start = i128::from(seg.start_utc) + off;
          let seg_local_end = i128::from(seg.end_utc) + off;
          if local_secs_128 < seg_local_start {
            if off > prev_off && local_secs_128 >= i128::from(seg.start_utc) + prev_off {
              return Self::resolve_gap_ms(seg.start_utc, policy.gap);
            }
            let next_guess = i64::try_from(local_secs_128 - prev_off).ok()?.min(seg.start_utc.checked_sub(1)?);
            ret_if!(next_guess == guess_utc, None);
            guess_utc = next_guess;
            continue;
          }
          if local_secs_128 >= seg_local_end {
            if next_off > off && local_secs_128 < i128::from(seg.end_utc) + next_off {
              return Self::resolve_gap_ms(seg.end_utc, policy.gap);
            }
            let next_guess = i64::try_from(local_secs_128 - next_off).ok()?.max(seg.end_utc);
            ret_if!(next_guess == guess_utc, None);
            guess_utc = next_guess;
            continue;
          }
          let cand_utc = i64::try_from(local_secs_128 - off).ok()?;
          if off < prev_off && local_secs_128 < i128::from(seg.start_utc) + prev_off {
            let first_utc = i64::try_from(local_secs_128 - prev_off).ok()?;
            if first_utc >= seg.prev_start_utc || self.offset_at_utc(first_utc) == seg.prev_offset_secs {
              return Self::resolve_fold_ms(first_utc, cand_utc, subsec_ms, policy.fold);
            }
          }
          if next_off < off && local_secs_128 >= i128::from(seg.end_utc) + next_off {
            let second_utc = i64::try_from(local_secs_128 - next_off).ok()?;
            if second_utc < seg.next_end_utc || self.offset_at_utc(second_utc) == seg.next_offset_secs {
              return Self::resolve_fold_ms(cand_utc, second_utc, subsec_ms, policy.fold);
            }
          }
          return i64::try_from(i128::from(cand_utc) * 1_000 + subsec_ms).ok().map(LocalResolution::Single);
        }
        None
      }
    }
  }
}
impl FromStr for CronTimeZone {
  type Err = CronError;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s)
  }
}
const fn mwd(month: u8, week: u8, weekday: u8, hour: i32, min: i32) -> DstTransition {
  DstTransition::MonthWeekDay { month, week, weekday, time_secs: hour * 3600 + min * 60 }
}
fn lookup_iana_zone(name: &str) -> Option<CronTimeZone> {
  const NA: (DstTransition, DstTransition) = (mwd(3, 2, 0, 2, 0), mwd(11, 1, 0, 2, 0));
  const AU: (DstTransition, DstTransition) = (mwd(10, 1, 0, 2, 0), mwd(4, 1, 0, 3, 0));
  let dst = |s_m: i32, d_m: i32, (s, e)| CronTimeZone::Dst(DstRule { std_offset_secs: s_m * 60, dst_offset_secs: d_m * 60, start: s, end: e });
  let eu = |s_h: i32| dst(s_h * 60, (s_h + 1) * 60, (mwd(3, 5, 0, s_h + 1, 0), mwd(10, 5, 0, s_h + 2, 0)));
  let fix = |m: i32| CronTimeZone::FixedOffset(m * 60);
  Some(match name {
    s if is_utc_alias(s) => CronTimeZone::Utc,
    "Pacific/Honolulu" => fix(-600),
    "America/Phoenix" => fix(-420),
    "America/Mexico_City" | "America/Guatemala" | "America/Costa_Rica" => fix(-360),
    "America/Bogota" | "America/Lima" | "America/Panama" => fix(-300),
    "America/Caracas" | "America/La_Paz" => fix(-240),
    "America/Sao_Paulo" | "America/Argentina/Buenos_Aires" | "America/Montevideo" => fix(-180),
    "Africa/Lagos" => fix(60),
    "Africa/Johannesburg" => fix(120),
    "Europe/Moscow" | "Europe/Istanbul" | "Asia/Riyadh" | "Asia/Qatar" | "Africa/Nairobi" => fix(180),
    "Asia/Dubai" => fix(240),
    "Asia/Karachi" => fix(300),
    "Asia/Kolkata" | "Asia/Calcutta" => fix(330),
    "Asia/Kathmandu" => fix(345),
    "Asia/Dhaka" => fix(360),
    "Asia/Bangkok" | "Asia/Jakarta" | "Asia/Ho_Chi_Minh" => fix(420),
    "Asia/Shanghai" | "Asia/Hong_Kong" | "Asia/Singapore" | "Asia/Taipei" | "Asia/Manila" | "Asia/Kuala_Lumpur" | "Australia/Perth" => fix(480),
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
    "America/Santiago" => dst(-240, -180, (mwd(9, 1, 6, 24, 0), mwd(4, 1, 6, 24, 0))),
    "Europe/London" | "Europe/Lisbon" => eu(0),
    "Europe/Dublin" => dst(60, 0, (mwd(10, 5, 0, 2, 0), mwd(3, 5, 0, 1, 0))),
    "Europe/Berlin" | "Europe/Paris" | "Europe/Amsterdam" | "Europe/Brussels" | "Europe/Madrid" | "Europe/Rome" | "Europe/Vienna" | "Europe/Zurich" | "Europe/Stockholm" | "Europe/Warsaw"
    | "Europe/Prague" | "Europe/Oslo" | "Europe/Copenhagen" | "Europe/Budapest" => eu(1),
    "Europe/Athens" | "Europe/Helsinki" | "Europe/Bucharest" | "Europe/Sofia" | "Europe/Kyiv" => eu(2),
    "Africa/Cairo" => dst(120, 180, (mwd(4, 5, 5, 0, 0), mwd(10, 5, 4, 24, 0))),
    "Australia/Adelaide" => dst(570, 630, AU),
    "Australia/Sydney" | "Australia/Melbourne" | "Australia/Hobart" | "Australia/Canberra" => dst(600, 660, AU),
    "Australia/Lord_Howe" => dst(630, 660, (mwd(10, 1, 0, 2, 0), mwd(4, 1, 0, 2, 0))),
    "Pacific/Auckland" => dst(720, 780, (mwd(9, 5, 0, 2, 0), mwd(4, 1, 0, 3, 0))),
    "Pacific/Chatham" => dst(765, 825, (mwd(9, 5, 0, 2, 45), mwd(4, 1, 0, 3, 45))),
    _ => return None,
  })
}
fn tz_err(msg: &str, full: &str) -> CronError {
  cron_err(format!("{msg} in timezone '{full}'"))
}
fn parse_tz_abbr<'a>(s: &'a str, full: &str) -> Result<&'a str, CronError> {
  let bytes = s.as_bytes();
  if let Some(rest) = bytes.strip_prefix(b"<") {
    let end = rest.iter().position(|&b| b == b'>').ok_or_else(|| tz_err("invalid quoted timezone abbreviation", full))?;
    ensure!((3..=16).contains(&end) && rest[..end].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-')), tz_err("invalid quoted timezone abbreviation", full));
    return Ok(&s[end + 2..]);
  }
  let i = bytes.iter().take_while(|b| b.is_ascii_alphabetic()).count();
  (3..=16).contains(&i).then_some(&s[i..]).ok_or_else(|| cron_err(format!("unknown or malformed timezone '{full}'")))
}
fn parse_uint_prefix<'a>(s: &'a str, max_digits: usize, max_val: u32, label: &str, full: &str) -> Result<(u32, &'a str), CronError> {
  let len = s.bytes().take_while(u8::is_ascii_digit).count();
  ensure!(len > 0 && len <= max_digits, tz_err("invalid numeric field", full));
  let val = s[..len].parse::<u32>().map_err(|_| tz_err("numeric overflow", full))?;
  ensure!(val <= max_val, tz_err(label, full));
  Ok((val, &s[len..]))
}
fn parse_hms_offset<'a>(s: &'a str, max_hour: u32, full: &str) -> Result<(i32, &'a str), CronError> {
  let (sign, rest) = s.strip_prefix('+').map_or_else(|| s.strip_prefix('-').map_or((1i32, s), |r| (-1, r)), |r| (1, r));
  let (h, rest) = parse_uint_prefix(rest, if max_hour >= 100 { 3 } else { 2 }, max_hour, "hour out of range", full)?;
  let (has_m, (m, rest)) = rest.strip_prefix(':').map_or(Ok((false, (0, rest))), |r| parse_uint_prefix(r, 2, 59, "minute out of range", full).map(|v| (true, v)))?;
  let (sec, rest) = if has_m { rest.strip_prefix(':').map_or(Ok((0, rest)), |r| parse_uint_prefix(r, 2, 59, "second out of range", full))? } else { (0, rest) };
  let total = (h as i32).checked_mul(3600).and_then(|v| v.checked_add((m as i32) * 60 + sec as i32)).and_then(|v| v.checked_mul(sign)).ok_or_else(|| tz_err("offset overflow", full))?;
  Ok((total, rest))
}
fn parse_posix_transition<'a>(s: &'a str, full: &str) -> Result<(DstTransition, &'a str), CronError> {
  let parse_time = |r: &'a str| r.strip_prefix('/').map_or(Ok((7200, r)), |x| parse_hms_offset(x, 167, full));
  let (tr, rest) = if let Some(r) = s.strip_prefix('M') {
    let (mo, r) = parse_uint_prefix(r, 2, 99, "", full)?;
    let (wk, r) = parse_uint_prefix(r.strip_prefix('.').ok_or_else(|| tz_err("malformed M-rule", full))?, 1, 9, "", full)?;
    let (wd, r) = parse_uint_prefix(r.strip_prefix('.').ok_or_else(|| tz_err("malformed M-rule", full))?, 1, 9, "", full)?;
    let (time_secs, r) = parse_time(r)?;
    (DstTransition::MonthWeekDay { month: mo as u8, week: wk as u8, weekday: wd as u8, time_secs }, r)
  } else {
    let (is_j1, r) = s.strip_prefix('J').map_or((false, s), |x| (true, x));
    let (d, r) = parse_uint_prefix(r, 3, 999, "", full)?;
    let (time_secs, r) = parse_time(r)?;
    (if is_j1 { DstTransition::Julian1 { day: d as u16, time_secs } } else { DstTransition::Julian0 { day: d as u16, time_secs } }, r)
  };
  Ok((tr.validate()?, rest))
}
fn parse_posix_tz(tz: &str) -> Result<CronTimeZone, CronError> {
  let rest = parse_tz_abbr(tz, tz)?;
  ensure!(!rest.is_empty(), cron_err(format!("unknown timezone '{tz}'")));
  let (posix_std_off, rest) = parse_hms_offset(rest, 24, tz)?;
  let std_utc_off = check_utc_offset(posix_std_off.checked_neg().ok_or_else(|| tz_err("offset overflow", tz))?)?;
  ret_if!(rest.is_empty(), CronTimeZone::fixed_offset(std_utc_off));
  let rest = parse_tz_abbr(rest, tz)?;
  let (raw_dst, rest) = match rest.as_bytes().first() {
    Some(b',') => (std_utc_off.checked_add(3600), rest),
    Some(&b'+' | &b'-' | b'0'..=b'9') => {
      let (off, r) = parse_hms_offset(rest, 24, tz)?;
      (off.checked_neg(), r)
    }
    _ => return Err(tz_err("missing DST transition rules", tz)),
  };
  let dst_utc_off = check_utc_offset(raw_dst.ok_or_else(|| tz_err("DST offset overflow", tz))?)?;
  let (start, rest) = parse_posix_transition(rest.strip_prefix(',').ok_or_else(|| tz_err("expected ',' before DST start rule", tz))?, tz)?;
  let (end, rest) = parse_posix_transition(rest.strip_prefix(',').ok_or_else(|| tz_err("expected ',' before DST end rule", tz))?, tz)?;
  ensure!(rest.is_empty(), tz_err("unexpected trailing characters", tz));
  DstRule::new(std_utc_off, dst_utc_off, start, end).map(CronTimeZone::Dst)
}
