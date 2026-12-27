//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).
use cordis_core::civil_from_days;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{borrow::Cow, fmt, str::FromStr};
const SECS_PER_DAY: i64 = 86_400;
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;
pub const MAX_CRON_EXPR_BYTES: usize = 1024;
pub const MAX_CRON_FIELD_SEGMENTS: usize = 64;
const DOM_WILD: u8 = 1;
const DOW_WILD: u8 = 2;
const DOM_LW: u8 = 4;
const ALL_DAYS_WILD: u8 = 3;
const FLAG_ALL_WILD: u8 = 8;
const FLAG_DOW_ONLY: u8 = 16;
const FLAG_DOM_SIMPLE: u8 = 32;
const FLAG_EVERY_SEC: u8 = 64;
const FLAG_SINGLE_TOD: u8 = 128;
const ALL_MONTHS_MASK: u16 = 0x1FFE;
const ALL_60_MASK: u64 = (1u64 << 60) - 1;
const ALL_24_MASK: u32 = (1u32 << 24) - 1;
const F_DOM: u8 = 3;
const F_MON: u8 = 4;
const F_DOW: u8 = 5;
const FIELD_NAMES: [&str; 6] = ["second", "minute", "hour", "day-of-month", "month", "day-of-week"];
#[cfg(feature = "cron-tz")]
pub const MAX_TIMEZONE_BYTES: usize = 128;
const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const CUM_DAYS: [[u16; 12]; 2] = [[0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334], [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335]];
const STEP_60_MASKS: [u64; 61] = {
  let (mut tbl, mut s) = ([0u64; 61], 1usize);
  while s <= 60 {
    let (mut m, mut v) = (0u64, 0usize);
    while v < 60 {
      (m, v) = (m | (1u64 << v), v + s);
    }
    (tbl[s], s) = (m, s + 1);
  }
  tbl
};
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
    de_bounded_string::<4096, D>(d).map(Self)
  }
}
impl fmt::Display for CronError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for CronError {}
#[derive(Clone, PartialEq, Eq)]
enum ExprText {
  Inline(u8, [u8; 30]),
  Heap(Box<str>),
}
impl ExprText {
  fn new(s: &str) -> Self {
    ret_if!(s.len() > 30, Self::Heap(Box::from(s)));
    let mut buf = [0u8; 30];
    buf[..s.len()].copy_from_slice(s.as_bytes());
    Self::Inline(s.len() as u8, buf)
  }
  fn as_str(&self) -> &str {
    match self {
      Self::Inline(len, buf) => std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or(""),
      Self::Heap(s) => s,
    }
  }
}
impl fmt::Debug for ExprText {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(self.as_str(), f)
  }
}
#[cfg(feature = "cron-tz")]
mod tz {
  use super::*;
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
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(remote = "Self")]
  pub enum DstTransition {
    MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 },
    Julian1 { day: u16, time_secs: i32 },
    Julian0 { day: u16, time_secs: i32 },
  }
  impl Serialize for DstTransition {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      Self::serialize(self, s)
    }
  }
  impl<'de> Deserialize<'de> for DstTransition {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      Self::deserialize(d)?.validate().map_err(serde::de::Error::custom)
    }
  }
  fn check_range<T: PartialOrd + fmt::Display>(val: T, min: T, max: T, label: &str) -> Result<(), CronError> {
    (val >= min && val <= max).then_some(()).ok_or_else(|| CronError(format!("DST transition {label} {val} out of range ({min}..={max})")))
  }
  impl DstTransition {
    fn validate(self) -> Result<Self, CronError> {
      let t = match self {
        Self::MonthWeekDay { month, week, weekday, time_secs } => (check_range(month, 1, 12, "month")?, check_range(week, 1, 5, "week")?, check_range(weekday, 0, 6, "weekday")?, time_secs).3,
        Self::Julian1 { day, time_secs } => (check_range(day, 1, 365, "Julian day")?, time_secs).1,
        Self::Julian0 { day, time_secs } => (check_range(day, 0, 365, "zero-based Julian day")?, time_secs).1,
      };
      (-604_799..=604_799).contains(&t).then_some(self).ok_or_else(|| CronError(format!("DST transition time {t}s out of range")))
    }
    const fn time_secs(self) -> i32 {
      match self {
        Self::MonthWeekDay { time_secs, .. } | Self::Julian1 { time_secs, .. } | Self::Julian0 { time_secs, .. } => time_secs,
      }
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
  impl Serialize for DstRule {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      Self::serialize(self, s)
    }
  }
  impl<'de> Deserialize<'de> for DstRule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      Self::deserialize(d)?.validate().map_err(serde::de::Error::custom)
    }
  }
  #[derive(Clone, Copy)]
  pub(super) struct OffsetSegment(pub(super) i64, pub(super) i64, pub(super) i32, pub(super) i32, pub(super) i32, pub(super) bool);
  impl DstRule {
    pub fn new(std_offset_secs: i32, dst_offset_secs: i32, start: DstTransition, end: DstTransition) -> Result<Self, CronError> {
      let (std_offset_secs, dst_offset_secs) = (check_utc_offset(std_offset_secs)?, check_utc_offset(dst_offset_secs)?);
      ensure!(std_offset_secs != dst_offset_secs, CronError("DST offset must differ from standard offset".into()));
      let (start, end) = (start.validate()?, end.validate()?);
      ensure!(start != end, CronError("DST start and end transitions cannot be identical".into()));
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
    pub fn offset_at_utc(&self, utc_secs: i64) -> i32 {
      self.segment_at_utc(utc_secs, true).map_or(self.std_offset_secs, |seg| seg.2)
    }
    #[inline]
    fn pair_in_year(self, year_start: i64, leap: bool) -> Option<(i64, i64)> {
      Some((self.start.utc_secs_in_year_with_start(year_start, leap, self.std_offset_secs)?, self.end.utc_secs_in_year_with_start(year_start, leap, self.dst_offset_secs)?))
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
        && let (Some(ys_secs), Some(ye_secs)) = (year_start.checked_mul(SECS_PER_DAY), year_start.checked_add(365 + i64::from(leap)).and_then(|d| d.checked_mul(SECS_PER_DAY)))
      {
        let (t_early, off_before, off_mid, t_late, off_after) =
          if s0 < e0 { (s0, self.std_offset_secs, self.dst_offset_secs, e0, self.std_offset_secs) } else { (e0, self.dst_offset_secs, self.std_offset_secs, s0, self.dst_offset_secs) };
        if t_early >= ys_secs.saturating_add(2 * SECS_PER_DAY) && t_late <= ye_secs.saturating_sub(2 * SECS_PER_DAY) {
          ret_if!(utc_secs >= t_early && utc_secs < t_late, Some(OffsetSegment(t_early, t_late, off_mid, off_before, off_after, false)));
          if allow_approx && t_early >= ys_secs.saturating_add(9 * SECS_PER_DAY) && t_late <= ye_secs.saturating_sub(9 * SECS_PER_DAY) {
            let (s, e, off, approx) = if utc_secs < t_early { (ys_secs.saturating_sub(2 * SECS_PER_DAY), t_early, off_before, false) } else { (t_late, ye_secs, off_after, true) };
            return Some(OffsetSegment(s, e, off, off_mid, off_mid, approx));
          }
        }
      }
      self.segment_at_utc_slow(year, year_start, leap, s0, e0, utc_secs)
    }
    #[cold]
    fn segment_at_utc_slow(self, year: i64, year_start: i64, leap: bool, s0: i64, e0: i64, utc_secs: i64) -> Option<OffsetSegment> {
      let (lp, ln) = (is_leap_year(year.checked_sub(1)?), is_leap_year(year.checked_add(1)?));
      let ((sp, ep), (sn, en), so, doff) =
        (self.pair_in_year(year_start.checked_sub(365 + i64::from(lp))?, lp)?, self.pair_in_year(year_start.checked_add(365 + i64::from(leap))?, ln)?, self.std_offset_secs, self.dst_offset_secs);
      let mut tr = [(sp, so, doff), (ep, doff, so), (s0, so, doff), (e0, doff, so), (sn, so, doff), (en, doff, so)];
      tr.sort_unstable_by_key(|&(t, _, _)| t);
      tr.windows(2).find(|w| w[0].0 < w[1].0 && utc_secs >= w[0].0 && utc_secs < w[1].0).map(|w| OffsetSegment(w[0].0, w[1].0, w[0].2, w[0].1, w[1].2, false))
    }
    fn validate(self) -> Result<Self, CronError> {
      Self::new(self.std_offset_secs, self.dst_offset_secs, self.start, self.end)
    }
  }
  const MAX_TZIF_BYTES: usize = 65_536;
  #[cfg(not(target_arch = "wasm32"))]
  const MAX_CACHED_TZIF_ZONES: usize = 1024;
  struct TzifZone {
    name: Box<str>,
    transitions: Box<[i64]>,
    type_indices: Box<[u8]>,
    types: Box<[i32]>,
    initial_offset: i32,
    footer: Option<CronTimeZone>,
    std_offset_secs: i32,
    max_offset_secs: i32,
  }
  impl TzifZone {
    #[inline]
    fn offset_at_index(&self, idx: usize) -> i32 {
      self.types[usize::from(self.type_indices[idx])]
    }
    #[inline]
    fn footer_fixed_offset(&self, fallback: i32) -> i32 {
      match self.footer {
        Some(CronTimeZone::Utc) => 0,
        Some(CronTimeZone::FixedOffset(off)) => off,
        _ => fallback,
      }
    }
    fn offset_at_utc(&self, utc_secs: i64) -> i32 {
      let n = self.transitions.len();
      if n == 0 {
        return self.footer.map_or(self.initial_offset, |f| f.offset_at_utc(utc_secs));
      }
      if utc_secs < self.transitions[0] {
        return self.initial_offset;
      }
      if utc_secs >= self.transitions[n - 1] {
        return match self.footer {
          Some(f) => f.offset_at_utc(utc_secs),
          None => self.offset_at_index(n - 1),
        };
      }
      let idx = self.transitions.partition_point(|&t| t <= utc_secs) - 1;
      self.offset_at_index(idx)
    }
    pub(super) fn segment_at_utc(&self, utc_secs: i64, allow_approx: bool) -> Option<OffsetSegment> {
      const MIN_BOUND: i64 = i64::MIN / 2;
      const MAX_BOUND: i64 = i64::MAX / 2;
      let n = self.transitions.len();
      if n == 0 {
        return match self.footer {
          Some(CronTimeZone::Dst(rule)) => rule.segment_at_utc(utc_secs, allow_approx),
          _ => {
            let off = self.footer_fixed_offset(self.initial_offset);
            Some(OffsetSegment(MIN_BOUND, MAX_BOUND, off, off, off, false))
          }
        };
      }
      if utc_secs < self.transitions[0] {
        let off = self.initial_offset;
        return Some(OffsetSegment(MIN_BOUND, self.transitions[0], off, off, self.offset_at_index(0), false));
      }
      let last_t = self.transitions[n - 1];
      if utc_secs >= last_t {
        let last_off = self.offset_at_index(n - 1);
        let prev_off = if n >= 2 { self.offset_at_index(n - 2) } else { self.initial_offset };
        return match self.footer {
          Some(CronTimeZone::Dst(rule)) => {
            let mut seg = rule.segment_at_utc(utc_secs, allow_approx)?;
            if seg.0 < last_t {
              seg.0 = last_t;
              seg.2 = last_off;
              seg.3 = prev_off;
            }
            Some(seg)
          }
          _ => {
            let off = self.footer_fixed_offset(last_off);
            Some(OffsetSegment(last_t, MAX_BOUND, off, prev_off, off, false))
          }
        };
      }
      let idx = self.transitions.partition_point(|&t| t <= utc_secs) - 1;
      let off = self.offset_at_index(idx);
      let prev_off = if idx == 0 { self.initial_offset } else { self.offset_at_index(idx - 1) };
      let next_off = self.offset_at_index(idx + 1);
      Some(OffsetSegment(self.transitions[idx], self.transitions[idx + 1], off, prev_off, next_off, false))
    }
  }
  #[derive(Clone, Copy)]
  pub struct IanaZone(&'static TzifZone);
  impl IanaZone {
    pub fn name(&self) -> &str {
      &self.0.name
    }
    pub(super) const fn max_offset_secs(&self) -> i32 {
      self.0.max_offset_secs
    }
    pub(super) fn segment_at_utc(&self, utc_secs: i64, allow_approx: bool) -> Option<OffsetSegment> {
      self.0.segment_at_utc(utc_secs, allow_approx)
    }
  }
  impl fmt::Debug for IanaZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_tuple("IanaZone").field(&self.0.name).finish()
    }
  }
  impl PartialEq for IanaZone {
    fn eq(&self, other: &Self) -> bool {
      std::ptr::eq(self.0, other.0) || self.0.name == other.0.name
    }
  }
  impl Eq for IanaZone {}
  fn validate_iana_name(name: &str) -> bool {
    ret_if!(name.is_empty() || name.len() > MAX_TIMEZONE_BYTES || name.starts_with('/') || name.ends_with('/'), false);
    let mut parts = 0usize;
    for comp in name.split('/') {
      parts += 1;
      ret_if!(comp.is_empty() || parts > 4, false);
      ret_if!(!comp.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+')), false);
    }
    parts >= 2
  }
  fn read_be_u32(slice: &[u8]) -> u32 {
    u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
  }
  fn read_tzif_header(slice: &[u8]) -> Result<(u8, [usize; 6]), CronError> {
    ensure!(slice.len() >= 44 && &slice[0..4] == b"TZif", CronError("malformed TZif header".into()));
    let ver = slice[4];
    ensure!(matches!(ver, b'2' | b'3'), CronError("unsupported TZif version (expected v2 or v3)".into()));
    let isut = read_be_u32(&slice[20..24]) as usize;
    let isstd = read_be_u32(&slice[24..28]) as usize;
    let leap = read_be_u32(&slice[28..32]) as usize;
    let time = read_be_u32(&slice[32..36]) as usize;
    let typ = read_be_u32(&slice[36..40]) as usize;
    let ch = read_be_u32(&slice[40..44]) as usize;
    ensure!((1..=256).contains(&typ), CronError("invalid TZif local time type count".into()));
    ensure!(isstd == 0 || isstd == typ, CronError("invalid TZif isstd count".into()));
    ensure!(isut == 0 || isut == typ, CronError("invalid TZif isut count".into()));
    Ok((ver, [isut, isstd, leap, time, typ, ch]))
  }
  fn parse_tzif_bytes(name: &str, bytes: &[u8]) -> Result<TzifZone, CronError> {
    ensure!(bytes.len() <= MAX_TZIF_BYTES, CronError(format!("TZif payload exceeds maximum of {MAX_TZIF_BYTES} bytes")));
    let (v1, [isut1, isstd1, leap1, time1, typ1, ch1]) = read_tzif_header(bytes)?;
    let v1_body = time1
      .checked_mul(5)
      .and_then(|n| n.checked_add(typ1.checked_mul(6)?))
      .and_then(|n| n.checked_add(ch1))
      .and_then(|n| n.checked_add(leap1.checked_mul(8)?))
      .and_then(|n| n.checked_add(isstd1))
      .and_then(|n| n.checked_add(isut1))
      .ok_or_else(|| CronError("TZif v1 size overflow".into()))?;
    let v2_off = 44usize.checked_add(v1_body).filter(|&o| o <= bytes.len()).ok_or_else(|| CronError("truncated TZif v1 block".into()))?;
    let (v2, [isut2, isstd2, leap2, time2, typ2, ch2]) = read_tzif_header(&bytes[v2_off..])?;
    ensure!(v2 == v1, CronError("mismatched TZif v1/v2 header versions".into()));
    let mut pos = v2_off.checked_add(44).ok_or_else(|| CronError("TZif offset overflow".into()))?;
    let trans_bytes = time2.checked_mul(8).ok_or_else(|| CronError("TZif transition size overflow".into()))?;
    let trans_end = pos.checked_add(trans_bytes).filter(|&e| e <= bytes.len()).ok_or_else(|| CronError("truncated TZif transitions".into()))?;
    let mut transitions = Vec::with_capacity(time2);
    for &chunk in bytes[pos..trans_end].as_chunks::<8>().0 {
      let t = i64::from_be_bytes(chunk);
      ensure!(transitions.last().is_none_or(|&prev| prev < t), CronError("non-monotonic TZif transition timestamps".into()));
      transitions.push(t);
    }
    pos = trans_end;
    let idx_end = pos.checked_add(time2).filter(|&e| e <= bytes.len()).ok_or_else(|| CronError("truncated TZif type indices".into()))?;
    let type_indices = bytes[pos..idx_end].to_vec();
    ensure!(type_indices.iter().all(|&i| usize::from(i) < typ2), CronError("TZif transition type index out of bounds".into()));
    pos = idx_end;
    let types_end = pos.checked_add(typ2 * 6).filter(|&e| e <= bytes.len()).ok_or_else(|| CronError("truncated TZif local time types".into()))?;
    let mut types = Vec::with_capacity(typ2);
    let mut isdst_flags = Vec::with_capacity(typ2);
    for &chunk in bytes[pos..types_end].as_chunks::<6>().0 {
      let utoff = i32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
      let isdst = chunk[4];
      let desig = chunk[5];
      ensure!((-SECS_PER_DAY as i32..=SECS_PER_DAY as i32).contains(&utoff), CronError(format!("TZif UTC offset {utoff}s out of range")));
      ensure!(isdst <= 1, CronError("invalid TZif isdst flag".into()));
      ensure!(usize::from(desig) < ch2, CronError("TZif designation index out of bounds".into()));
      types.push(utoff);
      isdst_flags.push(isdst);
    }
    pos = types_end;
    let tail_skip = ch2.checked_add(leap2.checked_mul(12).ok_or_else(|| CronError("TZif leap size overflow".into()))?).ok_or_else(|| CronError("TZif tail overflow".into()))?;
    pos = pos.checked_add(tail_skip).filter(|&e| e <= bytes.len()).ok_or_else(|| CronError("truncated TZif designations or leap records".into()))?;
    let std_end = pos.checked_add(isstd2).filter(|&e| e <= bytes.len()).ok_or_else(|| CronError("truncated TZif isstd flags".into()))?;
    ensure!(bytes[pos..std_end].iter().all(|&b| b <= 1), CronError("invalid TZif isstd flag".into()));
    pos = std_end;
    let ut_end = pos.checked_add(isut2).filter(|&e| e <= bytes.len()).ok_or_else(|| CronError("truncated TZif isut flags".into()))?;
    ensure!(bytes[pos..ut_end].iter().all(|&b| b <= 1), CronError("invalid TZif isut flag".into()));
    pos = ut_end;
    let footer_slice = &bytes[pos..];
    ensure!(footer_slice.len() >= 2 && footer_slice[0] == b'\n' && footer_slice[footer_slice.len() - 1] == b'\n', CronError("malformed TZif POSIX footer".into()));
    let inner = &footer_slice[1..footer_slice.len() - 1];
    ensure!(!inner.contains(&b'\n'), CronError("unexpected newline inside TZif POSIX footer".into()));
    let footer = if inner.is_empty() {
      None
    } else {
      let s = std::str::from_utf8(inner).map_err(|_| CronError("non-UTF-8 TZif POSIX footer".into()))?;
      Some(parse_posix_tz(s)?)
    };
    let initial_offset = types[0];
    let std_offset_secs = footer.map_or_else(
      || {
        type_indices
          .iter()
          .rev()
          .find_map(|&idx| (isdst_flags[usize::from(idx)] == 0).then(|| types[usize::from(idx)]))
          .or_else(|| isdst_flags.iter().position(|&d| d == 0).map(|i| types[i]))
          .unwrap_or(initial_offset)
      },
      |f| f.std_offset_secs(),
    );
    let mut max_offset_secs = types.iter().copied().fold(initial_offset, i32::max);
    if let Some(f) = footer {
      let f_max = match f {
        CronTimeZone::Utc => 0,
        CronTimeZone::FixedOffset(off) => off,
        CronTimeZone::Dst(rule) => rule.max_offset_secs(),
        CronTimeZone::Iana(tz) => tz.max_offset_secs(),
      };
      max_offset_secs = max_offset_secs.max(f_max);
    }
    Ok(TzifZone {
      name: Box::from(name),
      transitions: transitions.into_boxed_slice(),
      type_indices: type_indices.into_boxed_slice(),
      types: types.into_boxed_slice(),
      initial_offset,
      footer,
      std_offset_secs,
      max_offset_secs,
    })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn load_tzif_from_disk(name: &str) -> Result<Option<TzifZone>, CronError> {
    use std::io::Read;
    use std::path::PathBuf;
    let base = std::env::var_os("TZDIR").filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/usr/share/zoneinfo"));
    let Ok(canon_base) = std::fs::canonicalize(&base) else { return Ok(None) };
    let Ok(canon_target) = std::fs::canonicalize(base.join(name)) else { return Ok(None) };
    ensure!(canon_target.starts_with(&canon_base), CronError(format!("timezone path escapes zoneinfo directory: '{name}'")));
    let file = std::fs::File::open(&canon_target).map_err(|e| CronError(format!("failed to read timezone '{name}': {e}")))?;
    let meta = file.metadata().map_err(|e| CronError(format!("failed to stat timezone '{name}': {e}")))?;
    ensure!(meta.is_file(), CronError(format!("timezone path '{name}' is not a regular file")));
    ensure!(meta.len() <= MAX_TZIF_BYTES as u64, CronError(format!("timezone file '{name}' exceeds maximum of {MAX_TZIF_BYTES} bytes")));
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_TZIF_BYTES as u64 + 1).read_to_end(&mut buf).map_err(|e| CronError(format!("failed to read timezone '{name}': {e}")))?;
    ensure!(buf.len() <= MAX_TZIF_BYTES, CronError(format!("timezone file '{name}' exceeds maximum of {MAX_TZIF_BYTES} bytes")));
    parse_tzif_bytes(name, &buf).map(Some)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn load_cached_iana(name: &str) -> Result<Option<CronTimeZone>, CronError> {
    use cordis_core::FastMap;
    use cordis_core::lock::lock;
    use std::sync::{LazyLock, Mutex};
    static TZIF_CACHE: LazyLock<Mutex<FastMap<Box<str>, &'static TzifZone>>> = LazyLock::new(|| Mutex::new(FastMap::default()));
    if let Some(&tz) = lock(&TZIF_CACHE).get(name) {
      return Ok(Some(CronTimeZone::Iana(IanaZone(tz))));
    }
    let Some(parsed) = load_tzif_from_disk(name)? else { return Ok(None) };
    let mut cache = lock(&TZIF_CACHE);
    if let Some(&tz) = cache.get(name) {
      return Ok(Some(CronTimeZone::Iana(IanaZone(tz))));
    }
    ensure!(cache.len() < MAX_CACHED_TZIF_ZONES, CronError("timezone cache capacity exceeded".into()));
    let leaked: &'static TzifZone = Box::leak(Box::new(parsed));
    cache.insert(Box::from(name), leaked);
    Ok(Some(CronTimeZone::Iana(IanaZone(leaked))))
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
  pub enum CronTimeZone {
    #[default]
    Utc,
    FixedOffset(i32),
    Dst(DstRule),
    Iana(IanaZone),
  }
  fn de_bounded_tz_cow<'de, 'a, D: Deserializer<'de>>(d: D) -> Result<Cow<'a, str>, D::Error> {
    de_bounded_string::<MAX_TIMEZONE_BYTES, D>(d).map(Cow::Owned)
  }
  #[derive(Serialize, Deserialize)]
  enum WireTimeZone<'a> {
    Utc,
    FixedOffset(i32),
    Dst(DstRule),
    Iana(#[serde(deserialize_with = "de_bounded_tz_cow")] Cow<'a, str>),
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
        WireTimeZone::Iana(name) => Self::parse_iana(&name).map_err(serde::de::Error::custom),
      }
    }
  }
  impl CronTimeZone {
    fn parse_iana(name: &str) -> Result<Self, CronError> {
      ret_if!(matches!(name, "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z"), Ok(Self::Utc));
      ensure!(validate_iana_name(name), CronError(format!("invalid IANA timezone name '{name}'")));
      #[cfg(not(target_arch = "wasm32"))]
      if let Some(tz) = load_cached_iana(name)? {
        return Ok(tz);
      }
      lookup_iana_zone(name).ok_or_else(|| CronError(format!("unknown timezone '{name}'")))
    }
    pub fn parse(tz: &str) -> Result<Self, CronError> {
      ensure!(!tz.is_empty(), CronError("timezone string is empty".into()));
      ensure!(tz.len() <= MAX_TIMEZONE_BYTES, CronError(format!("timezone length {} exceeds maximum of {MAX_TIMEZONE_BYTES} bytes", tz.len())));
      ensure!(!tz.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()), CronError(format!("invalid whitespace or control character in timezone '{tz}'")));
      ret_if!(matches!(tz, "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z"), Ok(Self::Utc));
      if validate_iana_name(tz) {
        return Self::parse_iana(tz);
      }
      parse_posix_tz(tz)
    }
    #[doc(hidden)]
    pub fn __validate_tzif_bytes(bytes: &[u8]) -> Result<(), CronError> {
      parse_tzif_bytes("test/tzif", bytes).map(|_| ())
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
    pub const fn dst(rule: DstRule) -> Self {
      Self::Dst(rule)
    }
    pub const fn std_offset_secs(&self) -> i32 {
      match self {
        Self::Utc => 0,
        Self::FixedOffset(off) => *off,
        Self::Dst(rule) => rule.std_offset_secs,
        Self::Iana(tz) => tz.0.std_offset_secs,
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
      "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z" => CronTimeZone::Utc,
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
    CronError(format!("{msg} in timezone '{full}'"))
  }
  fn parse_tz_abbr<'a>(s: &'a str, full: &str) -> Result<&'a str, CronError> {
    let bytes = s.as_bytes();
    if let Some(rest) = bytes.strip_prefix(b"<") {
      let end = rest.iter().position(|&b| b == b'>').ok_or_else(|| tz_err("invalid quoted timezone abbreviation", full))?;
      ensure!((3..=16).contains(&end) && rest[..end].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-')), tz_err("invalid quoted timezone abbreviation", full));
      return Ok(&s[end + 2..]);
    }
    let i = bytes.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    (3..=16).contains(&i).then_some(&s[i..]).ok_or_else(|| CronError(format!("unknown or malformed timezone '{full}'")))
  }
  fn parse_uint_prefix<'a>(s: &'a str, max_digits: usize, max_val: u32, label: &str, full: &str) -> Result<(u32, &'a str), CronError> {
    let bytes = s.as_bytes();
    let len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    ensure!(len > 0 && len <= max_digits, tz_err("invalid numeric field", full));
    let val = bytes[..len].iter().try_fold(0u32, |acc, &b| acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))).ok_or_else(|| tz_err("numeric overflow", full))?;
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
    ensure!(!rest.is_empty(), CronError(format!("unknown timezone '{tz}'")));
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
}
#[cfg(feature = "cron-tz")]
pub use tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, IanaZone};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
  // (second, minute, hour, dom, month, dow, dow_nth)
  m: (u64, u64, u32, [u32; 3], u16, [u8; 2], u64),
  // (uniform_recip, first_sod, first_ms, uniform_period, flags, first_sec)
  f: (u64, u32, u32, u32, u8, u8),
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
  expression: ExprText,
}
const fn compute_uniform_period(second: u64, minute: u64, hour: u32) -> u32 {
  let (mask, span, mul): (u64, u32, u32) = if hour == ALL_24_MASK && minute == ALL_60_MASK {
    (second, 60, 1)
  } else if hour == ALL_24_MASK && second.count_ones() == 1 {
    (minute, 60, 60)
  } else if second.count_ones() == 1 && minute.count_ones() == 1 {
    (hour as u64, 24, 3600)
  } else {
    return 0;
  };
  let count = mask.count_ones();
  ret_if!(count == 0 || !span.is_multiple_of(count), 0);
  ret_if!(count == 1, span * mul);
  let (step, first) = (span / count, mask.trailing_zeros());
  if first < step && (((mask << step) & ((1u64 << span) - 1)) | (1u64 << first)) == mask { step * mul } else { 0 }
}
type PresetSpec = (u64, u64, u32, [u32; 3], u16, [u8; 2], u8);
fn lookup_preset(p: &str) -> Option<PresetSpec> {
  let (name, vals) = match (p.as_bytes().first()?.to_ascii_lowercase(), p.len()) {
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
  let (bytes, mut fields, mut count, mut i) = (expanded.as_bytes(), [""; 6], 0usize, 0usize);
  while i < bytes.len() {
    let b = bytes[i];
    if b == b' ' || b.is_ascii_whitespace() {
      i += 1;
      continue;
    }
    ret_if!(b >= 0x80, split_cron_fields_unicode(expanded));
    let start = i;
    i += 1;
    while i < bytes.len() && bytes[i] != b' ' && !bytes[i].is_ascii_whitespace() {
      ret_if!(bytes[i] >= 0x80, split_cron_fields_unicode(expanded));
      i += 1;
    }
    (count < 6).then(|| fields[count] = &expanded[start..i]);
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
      let (second, minute, hour, month) = (if five { 1 } else { parse_mask(s, 0, 0, 59)? }, parse_mask(m, 1, 0, 59)?, parse_mask(h, 2, 0, 23)? as u32, parse_mask(mo, F_MON, 1, 12)? as u16);
      let ((dom, dom_flags), (dow, dow_nth, dow_flags)) = (parse_dom(d)?, parse_dow(dw)?);
      let flags = dom_flags | dow_flags;
      ensure!(
        !(flags & DOM_WILD == 0 && flags & DOW_WILD != 0 && (month & 0x15AA) == 0)
          || MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (flags & DOM_LW != 0 || ((dom[0] | dom[2]) & valid_days(md)) != 0 || (dom[1] & ((1u32 << md) - 1)) != 0)),
        CronError("cron month and day-of-month combination can never occur".into())
      );
      (second, minute, hour, dom, month, dow, dow_nth, flags)
    };
    let mut uniform_period = compute_uniform_period(second, minute, hour);
    if month == ALL_MONTHS_MASK && (flags & ALL_DAYS_WILD) == ALL_DAYS_WILD {
      flags |= FLAG_ALL_WILD;
      (second == ALL_60_MASK && minute == ALL_60_MASK && hour == ALL_24_MASK).then(|| (flags, uniform_period) = (flags | FLAG_EVERY_SEC, 1));
    } else if month == ALL_MONTHS_MASK && (flags & DOM_WILD) != 0 && (flags & DOW_WILD) == 0 && dow_nth == 0 && dow[1] == 0 && (dow[0] & 0x7F) != 0 {
      flags |= FLAG_DOW_ONLY;
    }
    flags |= (u8::from((flags & DOM_WILD) == 0 && (flags & DOW_WILD) != 0 && (flags & DOM_LW) == 0 && dom[1] == 0 && dom[2] == 0) * FLAG_DOM_SIMPLE)
      | (u8::from(second.count_ones() == 1 && minute.count_ones() == 1 && hour.count_ones() == 1) * FLAG_SINGLE_TOD);
    let (first_sec, first_min, first_hour) = (second.trailing_zeros() as u8, minute.trailing_zeros() as u8, hour.trailing_zeros() as u8);
    let first_ms = u32::from(first_min) * 60 + u32::from(first_sec);
    let recip = if matches!(uniform_period, 0 | 1 | 86_400) { 0 } else { (u64::MAX / u64::from(uniform_period)).wrapping_add(1) };
    Ok(Self {
      m: (second, minute, hour, dom, month, dow, dow_nth),
      f: (recip, u32::from(first_hour) * 3600 + first_ms, first_ms, uniform_period, flags, first_sec),
      #[cfg(not(feature = "cron-tz"))]
      utc_offset_secs: 0,
      #[cfg(feature = "cron-tz")]
      timezone: CronTimeZone::Utc,
      #[cfg(feature = "cron-tz")]
      dst_policy: DstPolicy::default(),
      expression: ExprText::new(trimmed),
    })
  }
  pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
    let mut s = Self::parse(expr)?;
    #[cfg(feature = "cron-tz")]
    {
      s.timezone = CronTimeZone::fixed_offset(utc_offset_secs)?;
    }
    #[cfg(not(feature = "cron-tz"))]
    {
      s.utc_offset_secs = check_utc_offset(utc_offset_secs)?;
    }
    Ok(s)
  }
  pub fn expression(&self) -> &str {
    self.expression.as_str()
  }
  #[cfg(not(feature = "cron-tz"))]
  pub const fn utc_offset_secs(&self) -> i32 {
    self.utc_offset_secs
  }
  #[inline]
  pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
    let next = after_unix_secs.checked_add(1)?;
    #[cfg(feature = "cron-tz")]
    match self.timezone {
      CronTimeZone::Utc => self.next_local_secs_at_or_after(next),
      CronTimeZone::FixedOffset(off) => self.next_local_secs_at_or_after(next.checked_add(i64::from(off))?)?.checked_sub(i64::from(off)),
      CronTimeZone::Dst(rule) => self.next_utc_secs_segmented(next, i64::from(rule.max_offset_secs()), |u, approx| rule.segment_at_utc(u, approx)),
      CronTimeZone::Iana(tz) => self.next_utc_secs_segmented(next, i64::from(tz.max_offset_secs()), |u, approx| tz.segment_at_utc(u, approx)),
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
  fn next_utc_secs_segmented(&self, mut cur_utc: i64, max_off: i64, segment_at: impl Fn(i64, bool) -> Option<tz::OffsetSegment>) -> Option<i64> {
    for _ in 0..128 {
      let mut seg = segment_at(cur_utc, true)?;
      let (off, prev_off, next_off) = (i64::from(seg.2), i64::from(seg.3), i64::from(seg.4));
      if cur_utc == seg.0 && off > prev_off && self.dst_policy.gap == DstGapPolicy::ShiftForward {
        ret_if!(self.next_local_secs_at_or_after(seg.0.checked_add(prev_off)?)?.lt(&seg.0.checked_add(off)?), Some(seg.0));
      }
      let fold_second = self.dst_policy.fold == DstFoldPolicy::Second;
      let mut fold_start = (!seg.5 && next_off < off).then(|| seg.1.checked_sub(off - next_off)).flatten();
      if fold_second && fold_start.is_some_and(|s| cur_utc >= s) {
        cur_utc = seg.1;
        continue;
      }
      let local_start =
        if off < prev_off && cur_utc < seg.0.checked_add(prev_off - off)? && self.dst_policy.fold == DstFoldPolicy::First { seg.0.checked_add(prev_off)? } else { cur_utc.checked_add(off)? };
      let cand_local = self.next_local_secs_at_or_after(local_start)?;
      let cand_utc = cand_local.checked_sub(off)?;
      if cand_utc >= seg.1 && seg.5 {
        seg = segment_at(cur_utc, false)?;
        fold_start = (next_off < off).then(|| seg.1.checked_sub(off - next_off)).flatten();
      }
      ret_if!(cand_utc < seg.1, if fold_second && fold_start.is_some_and(|s| cand_utc >= s) { cand_local.checked_sub(next_off) } else { Some(cand_utc) });
      ret_if!(next_off > off && cand_local < seg.1.checked_add(next_off)? && self.dst_policy.gap == DstGapPolicy::ShiftForward, Some(seg.1));
      cur_utc = if next_off >= off && cand_local >= seg.1.checked_add(next_off)? { cand_local.checked_sub(max_off)?.max(seg.1) } else { seg.1 };
    }
    None
  }
  #[inline]
  pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
    self.next_utc_secs_after(div_euclid_pos(after_unix_millis, 1_000))?.checked_mul(1_000)
  }
  #[inline(always)]
  fn next_sod_delta(&self, sod: u32) -> Option<u32> {
    ret_if!((self.f.4 & FLAG_SINGLE_TOD) != 0, (sod <= self.f.1).then(|| self.f.1 - sod));
    let p = self.f.3;
    if p != 0 && p < SECS_PER_DAY as u32 {
      ret_if!(sod <= self.f.1, Some(self.f.1 - sod));
      let rem = fastmod_u32(sod - self.f.1, p, self.f.0);
      let delta = if rem == 0 { 0 } else { p - rem };
      return (sod + delta < SECS_PER_DAY as u32).then_some(delta);
    }
    let ((h, rem), (m, s)) = (((sod / 3600) as u8, sod % 3600), (((sod % 3600) / 60) as u8, (sod % 60) as u8));
    if (self.m.2 & (1u32 << h)) != 0 {
      if (self.m.1 & (1u64 << m)) != 0
        && let Some(ns) = next_bit(self.m.0, s)
      {
        return Some(u32::from(ns - s));
      }
      if let Some(nm) = next_bit(self.m.1, m + 1) {
        return Some(u32::from(nm) * 60 + u32::from(self.f.5) - rem);
      }
    }
    next_bit(u64::from(self.m.2), h + 1).map(|nh| u32::from(nh) * 3600 + self.f.2 - sod)
  }
  #[inline]
  fn next_local_secs_at_or_after(&self, local_secs: i64) -> Option<i64> {
    if (self.f.4 & FLAG_ALL_WILD) != 0 {
      ret_if!((self.f.4 & FLAG_EVERY_SEC) != 0, Some(local_secs));
      let sod = if local_secs >= 0 { (local_secs as u64 % SECS_PER_DAY as u64) as u32 } else { local_secs.rem_euclid(SECS_PER_DAY) as u32 };
      let p = self.f.3;
      let delta = if p == SECS_PER_DAY as u32 {
        if sod <= self.f.1 { self.f.1 - sod } else { SECS_PER_DAY as u32 + self.f.1 - sod }
      } else if p != 0 {
        let rem = fastmod_u32(if sod >= self.f.1 { sod - self.f.1 } else { sod + (SECS_PER_DAY as u32 - self.f.1) }, p, self.f.0);
        if rem == 0 { 0 } else { p - rem }
      } else {
        self.next_sod_delta(sod).unwrap_or(SECS_PER_DAY as u32 + self.f.1 - sod)
      };
      return local_secs.checked_add(i64::from(delta));
    }
    self.next_local_secs_calendar(local_secs)
  }
  fn next_local_secs_calendar(&self, local_secs: i64) -> Option<i64> {
    let days = div_euclid_pos(local_secs, SECS_PER_DAY);
    let sod = local_secs.wrapping_sub(days.wrapping_mul(SECS_PER_DAY)) as u32;
    if (self.f.4 & FLAG_DOW_ONLY) != 0 {
      let (dow, dow_mask) = (dow_from_days(days), self.m.5[0] & 0x7F);
      if (dow_mask & (1u8 << dow)) != 0
        && let Some(delta) = self.next_sod_delta(sod)
      {
        return local_secs.checked_add(i64::from(delta));
      }
      let delta_days = i64::from(((u32::from(dow_mask) | (u32::from(dow_mask) << 7)) >> (dow + 1)).trailing_zeros()) + 1;
      return local_secs.checked_add(delta_days * SECS_PER_DAY + i64::from(self.f.1) - i64::from(sod));
    }
    let (y0, mon, dom) = civil_from_days(days);
    let (leap0, month_start_days) = (is_leap_year(y0), days - i64::from(dom - 1));
    if (self.m.4 & (1 << mon)) != 0 {
      let simple = (self.f.4 & FLAG_DOM_SIMPLE) != 0;
      let dm = if simple { self.m.3[0] } else { self.day_mask_with_start(leap0, mon, month_start_days) };
      if (dm & (1 << dom)) != 0
        && let Some(delta) = self.next_sod_delta(sod)
      {
        return local_secs.checked_add(i64::from(delta));
      }
      let dm = if simple && dm >= (1u32 << 29) { dm & valid_days(days_in_month_leap(leap0, mon)) } else { dm };
      if let Some(d) = next_bit(u64::from(dm), dom + 1) {
        return (month_start_days + i64::from(d - 1)).checked_mul(SECS_PER_DAY)?.checked_add(i64::from(self.f.1));
      }
    }
    let y0_start = month_start_days - i64::from(CUM_DAYS[usize::from(leap0)][usize::from(mon - 1)]);
    let (sy, sm, mut year_start) =
      if (self.m.4 & (1 << mon)) != 0 { if mon < 12 { (y0, mon + 1, y0_start) } else { (y0.checked_add(1)?, 1, y0_start.checked_add(365 + i64::from(leap0))?) } } else { (y0, mon, y0_start) };
    for y in sy..=sy.saturating_add(40) {
      let leap = is_leap_year(y);
      let (cum, mut mc) = (&CUM_DAYS[usize::from(leap)], if y == sy { sm } else { 1 });
      while let Some(mo) = next_bit(u64::from(self.m.4), mc) {
        let d1 = year_start.checked_add(i64::from(cum[usize::from(mo - 1)]))?;
        let dm = self.day_mask_with_start(leap, mo, d1);
        ret_if!(dm != 0, d1.checked_add(i64::from(dm.trailing_zeros() as u8 - 1))?.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(self.f.1)));
        mc = mo + 1;
      }
      year_start = year_start.checked_add(365 + i64::from(leap))?;
    }
    None
  }
  #[inline]
  fn day_mask_with_start(&self, leap: bool, m: u8, first_day: i64) -> u32 {
    let dim = days_in_month_leap(leap, m);
    let valid = valid_days(dim);
    ret_if!((self.f.4 & FLAG_DOM_SIMPLE) != 0, self.m.3[0] & valid);
    let (dom_w, dow_w) = (self.f.4 & DOM_WILD != 0, self.f.4 & DOW_WILD != 0);
    ret_if!(dom_w && dow_w, valid);
    let first = if !dow_w || self.f.4 & DOM_LW != 0 || self.m.3[2] != 0 { dow_from_days(first_day) } else { 0 };
    let dom = if dom_w {
      0
    } else {
      let w = self.m.3[2] & valid;
      (self.m.3[0] & valid)
        | if self.m.3[1] != 0 { (self.m.3[1].reverse_bits() >> (31 - dim)) & valid } else { 0 }
        | if self.f.4 & DOM_LW != 0 { 1u32 << (dim - [2, 0, 0, 0, 0, 0, 1][usize::from((first + dim - 1) % 7)]) } else { 0 }
        | if w != 0 {
          let (last, sats, suns) = (1u32 << dim, w & dow_days(first, valid, 0x40), w & dow_days(first, valid, 0x01));
          (w & dow_days(first, valid, 0x3E)) | ((sats & 2) << 2) | ((sats & !2) >> 1) | ((suns & last) >> 2) | ((suns & !last) << 1)
        } else {
          0
        }
    };
    ret_if!(dow_w, dom);
    let nth = if self.m.6 == 0 { 0 } else { (0..5u32).fold(0u32, |a, k| a | (rot7(((self.m.6 >> (k * 7)) & 0x7F) as u8, first) << (k * 7 + 1))) & valid };
    let dow = dow_days(first, valid, self.m.5[0] & 0x7F) | if self.m.5[1] != 0 { dow_days(first, valid, self.m.5[1] & 0x7F) & (0x7Fu32 << (dim - 6)) } else { 0 } | nth;
    if dom_w { dow } else { (dom | dow) & valid }
  }
}
#[cfg(feature = "cron-tz")]
impl CronSchedule {
  pub fn parse_with_timezone(expr: &str, timezone: CronTimeZone) -> Result<Self, CronError> {
    Self::parse(expr)?.with_timezone(timezone)
  }
  pub fn parse_in_timezone(expr: &str, tz: &str) -> Result<Self, CronError> {
    Self::parse_with_timezone(expr, CronTimeZone::parse(tz)?)
  }
  pub fn with_timezone(mut self, timezone: CronTimeZone) -> Result<Self, CronError> {
    self.timezone = timezone.validate()?;
    Ok(self)
  }
  pub const fn with_dst_policy(mut self, dst_policy: DstPolicy) -> Self {
    self.dst_policy = dst_policy;
    self
  }
  pub const fn timezone(&self) -> &CronTimeZone {
    &self.timezone
  }
  pub const fn dst_policy(&self) -> DstPolicy {
    self.dst_policy
  }
  pub const fn utc_offset_secs(&self) -> i32 {
    self.timezone.std_offset_secs()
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
fn de_bounded_cow<'de, 'a, D: Deserializer<'de>>(d: D) -> Result<Cow<'a, str>, D::Error> {
  de_bounded_string::<MAX_CRON_EXPR_BYTES, D>(d).map(Cow::Owned)
}
#[derive(Serialize, Deserialize)]
struct Wire<'a> {
  #[serde(deserialize_with = "de_bounded_cow")]
  expression: Cow<'a, str>,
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
      expression: Cow::Borrowed(self.expression.as_str()),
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
    let res = Self::parse_with_timezone(&w.expression, w.timezone).map(|s| s.with_dst_policy(w.dst_policy));
    #[cfg(not(feature = "cron-tz"))]
    let res = Self::parse_with_offset(&w.expression, w.utc_offset_secs);
    res.map_err(serde::de::Error::custom)
  }
}
const fn try_parse_small_uint(bytes: &[u8]) -> Option<u32> {
  match bytes {
    [a @ b'0'..=b'9'] => Some((*a - b'0') as u32),
    [a @ b'0'..=b'9', b @ b'0'..=b'9'] => Some((*a - b'0') as u32 * 10 + (*b - b'0') as u32),
    _ => None,
  }
}
fn lookup_abbr(bytes: &[u8], is_dow: bool) -> Option<u32> {
  let &[a, b, c] = bytes else { return None };
  ret_if!(!(a.is_ascii_alphabetic() && b.is_ascii_alphabetic() && c.is_ascii_alphabetic()), None);
  let k = pack3(&[a | 0x20, b | 0x20, c | 0x20]);
  const DOW: [u32; 7] = [pack3(b"sun"), pack3(b"mon"), pack3(b"tue"), pack3(b"wed"), pack3(b"thu"), pack3(b"fri"), pack3(b"sat")];
  const MON: [u32; 12] =
    [pack3(b"jan"), pack3(b"feb"), pack3(b"mar"), pack3(b"apr"), pack3(b"may"), pack3(b"jun"), pack3(b"jul"), pack3(b"aug"), pack3(b"sep"), pack3(b"oct"), pack3(b"nov"), pack3(b"dec")];
  let (tbl, base): (&[u32], u32) = if is_dow { (&DOW, 0) } else { (&MON, 1) };
  tbl.iter().position(|&x| x == k).map(|i| i as u32 + base)
}
fn for_each_item(raw: &str, field: u8, mut f: impl FnMut(&str) -> Result<(), CronError>) -> Result<(), CronError> {
  if !raw.as_bytes().contains(&b',') {
    ensure!(!raw.is_empty(), CronError(format!("empty segment in {} field", FIELD_NAMES[field as usize])));
    return f(raw);
  }
  for (idx, item) in raw.split(',').enumerate() {
    ensure!(idx < MAX_CRON_FIELD_SEGMENTS, CronError(format!("too many segments in {} field (max {MAX_CRON_FIELD_SEGMENTS})", FIELD_NAMES[field as usize])));
    ensure!(!item.is_empty(), CronError(format!("empty segment in {} field", FIELD_NAMES[field as usize])));
    f(item)?;
  }
  Ok(())
}
fn try_parse_simple_mask(bytes: &[u8], field: u8, min: u32, max: u32) -> Option<u64> {
  let is_dow = field == F_DOW;
  if let Some(v) = try_parse_small_uint(bytes).filter(|&v| v >= min && v <= max) {
    return Some(1u64 << if is_dow { v % 7 } else { v });
  }
  if let [b'*', b'/', rest @ ..] = bytes
    && let Some(step) = try_parse_small_uint(rest).filter(|&s| s > 0)
  {
    let cmax = if is_dow { 6 } else { max };
    ret_if!(min == 0 && step <= 60, Some(STEP_60_MASKS[step as usize] & ((1u64 << (cmax + 1)) - 1)));
    let (mut mask, mut v) = (0u64, min);
    while v <= cmax {
      (mask, v) = (mask | (1u64 << v), v + step);
    }
    return Some(mask);
  }
  let pos = bytes.iter().position(|&b| b == b'-' || b == b',')?;
  let (l, r) = (&bytes[..pos], &bytes[pos + 1..]);
  if bytes[pos] == b'-' {
    let (a, b) = match (try_parse_small_uint(l), try_parse_small_uint(r)) {
      (Some(a), Some(b)) => (a, b),
      _ if is_dow => (lookup_abbr(l, true)?, lookup_abbr(r, true)?),
      _ => return None,
    };
    let cmax = if is_dow { 6 } else { max };
    (a >= min && b >= min && a <= cmax && b <= cmax && a <= b).then(|| ((1u64 << (b - a + 1)) - 1) << a)
  } else {
    let (a, b) = (try_parse_small_uint(l)?, try_parse_small_uint(r)?);
    (a >= min && b >= min && a <= max && b <= max).then(|| (1u64 << if is_dow { a % 7 } else { a }) | (1u64 << if is_dow { b % 7 } else { b }))
  }
}
fn parse_dom(raw: &str) -> Result<([u32; 3], u8), CronError> {
  let bytes = raw.as_bytes();
  ret_if!(matches!(bytes, b"*" | b"?"), Ok(([0; 3], DOM_WILD)));
  if let Some(m) = try_parse_simple_mask(bytes, F_DOM, 1, 31) {
    return Ok(([m as u32, 0, 0], 0));
  }
  let (mut dom, mut flags) = ([0u32; 3], 0u8);
  for_each_item(raw, F_DOM, |item| {
    let _: () = match item.as_bytes() {
      [b'L' | b'l'] => dom[1] |= 1,
      [b'L' | b'l', b'W' | b'w'] => flags |= DOM_LW,
      [b'L' | b'l', b'-', _, ..] => dom[1] |= 1u32 << parse_range(&item[2..], F_DOM, item, 1, 30, "day-of-month L offset")?,
      [.., b'W' | b'w'] => dom[2] |= 1u32 << parse_range(&item[..item.len() - 1], F_DOM, item, 1, 31, "day-of-month")?,
      b => dom[0] |= try_parse_simple_mask(b, F_DOM, 1, 31).map_or_else(|| parse_mask_item(item, F_DOM, 1, 31), Ok)? as u32,
    };
    Ok(())
  })?;
  Ok((dom, flags))
}
fn parse_dow(raw: &str) -> Result<([u8; 2], u64, u8), CronError> {
  let bytes = raw.as_bytes();
  ret_if!(matches!(bytes, b"*" | b"?"), Ok(([0; 2], 0, DOW_WILD)));
  if let Some(m) = try_parse_simple_mask(bytes, F_DOW, 0, 7) {
    return Ok(([m as u8, 0], 0, 0));
  }
  let (mut dow, mut nth) = ([0u8; 2], 0u64);
  for_each_item(raw, F_DOW, |item| {
    if let Some((l, r)) = item.split_once('#') {
      ensure!(!l.is_empty() && !r.is_empty() && !r.contains('#'), invalid_tok(item, F_DOW));
      nth |= 1u64 << ((parse_range(r, F_DOW, item, 1, 5, "day-of-week # occurrence")? - 1) * 7 + (parse_val(l, F_DOW, 0, 7)? % 7));
    } else if matches!(item.as_bytes(), [_, .., b'L' | b'l']) {
      dow[1] |= 1u8 << (parse_val(&item[..item.len() - 1], F_DOW, 0, 7)? % 7);
    } else {
      dow[0] |= parse_mask_item(item, F_DOW, 0, 7)? as u8;
    }
    Ok(())
  })?;
  Ok((dow, nth, 0))
}
fn parse_mask(raw: &str, field: u8, min: u32, max: u32) -> Result<u64, CronError> {
  let bytes = raw.as_bytes();
  ret_if!(bytes == b"*", Ok(((1u64 << (max - min + 1)) - 1) << min));
  if let Some(m) = try_parse_simple_mask(bytes, field, min, max) {
    return Ok(m);
  }
  let mut mask = 0u64;
  for_each_item(raw, field, |it| parse_mask_item(it, field, min, max).map(|m| mask |= m))?;
  Ok(mask)
}
fn parse_mask_item(item: &str, field: u8, min: u32, max: u32) -> Result<u64, CronError> {
  let (is_dow, cmax) = (field == F_DOW, if field == F_DOW { 6 } else { max });
  let (base, step) = match item.split_once('/') {
    Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => {
      let s = parse_u32(r, field, item)?;
      ensure!(s > 0, CronError(format!("step value must be > 0 in {} field", FIELD_NAMES[field as usize])));
      (l, Some(s))
    }
    Some(_) => return Err(invalid_tok(item, field)),
    None => (item, None),
  };
  let (start, end) = match base.split_once('-') {
    None if base == "*" => (min, cmax),
    Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => (parse_val(a, field, min, max)?, parse_val(b, field, min, max)?),
    Some(_) => return Err(invalid_tok(item, field)),
    None => {
      let a = parse_val(base, field, min, max)?;
      (a, if step.is_none() || (is_dow && a == 7) { a } else { cmax })
    }
  };
  let step = step.unwrap_or(1);
  ret_if!(step == 1 && start <= end, Ok(if is_dow && end == 7 { (if start < 7 { ((1u64 << (7 - start)) - 1) << start } else { 0 }) | 1 } else { ((1u64 << (end - start + 1)) - 1) << start }));
  let (mut mask, mut off) = (0u64, 0u32);
  let first_len = if start <= end { end - start + 1 } else { cmax.saturating_add(1).saturating_sub(start) };
  let total = if start <= end { first_len } else { first_len + (end - min + 1) };
  while off < total {
    let v = if off < first_len { start + off } else { min + (off - first_len) };
    mask |= 1u64 << if is_dow { v % 7 } else { v };
    let Some(n) = off.checked_add(step) else { break };
    off = n;
  }
  Ok(mask)
}
fn invalid_tok(tok: &str, field: u8) -> CronError {
  CronError(format!("invalid token '{tok}' in {} field", FIELD_NAMES[field as usize]))
}
fn parse_val(tok: &str, field: u8, min: u32, max: u32) -> Result<u32, CronError> {
  matches!(field, F_DOW | F_MON).then(|| lookup_abbr(tok.as_bytes(), field == F_DOW)).flatten().map_or_else(|| parse_range(tok, field, tok, min, max, FIELD_NAMES[field as usize]), Ok)
}
fn parse_range(s: &str, field: u8, full: &str, min: u32, max: u32, label: &str) -> Result<u32, CronError> {
  let v = parse_u32(s, field, full)?;
  (v >= min && v <= max).then_some(v).ok_or_else(|| CronError(format!("value {v} out of range for {label} ({min}..={max})")))
}
fn parse_u32(s: &str, field: u8, full: &str) -> Result<u32, CronError> {
  let bytes = s.as_bytes();
  if let Some(v) = try_parse_small_uint(bytes) {
    return Ok(v);
  }
  ensure!(!bytes.is_empty(), invalid_tok(full, field));
  bytes.iter().try_fold(0u32, |val, &b| {
    let d = b.wrapping_sub(b'0');
    (d <= 9).then(|| val.checked_mul(10)?.checked_add(u32::from(d))).flatten().ok_or_else(|| invalid_tok(full, field))
  })
}
#[inline]
fn div_euclid_pos(v: i64, d: i64) -> i64 {
  if v >= 0 { (v as u64 / d as u64) as i64 } else { v.div_euclid(d) }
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
const fn is_leap_year(y: i64) -> bool {
  (y & 3) == 0 && (y % 100 != 0 || y % 400 == 0)
}
const fn valid_days(dim: u8) -> u32 {
  ((1u64 << (dim as u32 + 1)) - 2) as u32
}
const fn days_in_month_leap(leap: bool, m: u8) -> u8 {
  if m == 2 { 28 + leap as u8 } else { MAX_D[(m - 1) as usize] }
}
#[inline(always)]
const fn fastmod_u32(n: u32, d: u32, recip: u64) -> u32 {
  (((recip.wrapping_mul(n as u64) as u128) * (d as u128)) >> 64) as u32
}
const fn pack3(b: &[u8; 3]) -> u32 {
  u32::from_le_bytes([b[0], b[1], b[2], 0])
}
