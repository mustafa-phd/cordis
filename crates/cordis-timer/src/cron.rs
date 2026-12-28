//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).
use cordis_core::civil_from_days;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{borrow::Cow, fmt, str::FromStr};
pub(crate) const SECS_PER_DAY: i64 = 86_400;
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
const F_YEAR: u8 = 6;
const YEAR_MIN: u32 = 1970;
const YEAR_MAX: u32 = 2099;
const FIELD_NAMES: [&str; 7] = ["second", "minute", "hour", "day-of-month", "month", "day-of-week", "year"];
#[cfg(feature = "cron-tz")]
pub const MAX_TIMEZONE_BYTES: usize = 128;
const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
pub(crate) const CUM_DAYS: [[u16; 12]; 2] = [[0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334], [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335]];
pub(crate) fn de_bounded_string<'de, const MAX: usize, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  let s = String::deserialize(d)?;
  (s.len() <= MAX).then_some(s).ok_or_else(|| serde::de::Error::custom(format!("string length exceeds maximum of {MAX} bytes")))
}
pub(crate) fn check_utc_offset(off: i32) -> Result<i32, CronError> {
  (MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&off).then_some(off).ok_or_else(|| CronError(format!("UTC offset {off}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})")))
}
#[cfg(feature = "cron-tz")]
pub(crate) fn cron_err(msg: String) -> CronError {
  CronError(msg)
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
pub use crate::tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, IanaZone};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
  // (second, minute, hour, dom, month, dow, dow_nth)
  m: (u64, u64, u32, [u32; 3], u16, [u8; 2], u64),
  // [0; 3] means unconstrained (`*`), otherwise bit (year - 1970) in 1970..=2099
  year: [u64; 3],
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
fn split_cron_fields(expanded: &str) -> Result<(bool, [&str; 6], Option<&str>), CronError> {
  let (bytes, mut fields, mut count, mut i) = (expanded.as_bytes(), [""; 7], 0usize, 0usize);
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
    (count < 7).then(|| fields[count] = &expanded[start..i]);
    count += 1;
  }
  match count {
    5 => Ok((true, ["0", fields[0], fields[1], fields[2], fields[3], fields[4]], None)),
    6 => Ok((false, [fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]], None)),
    7 => Ok((false, [fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]], Some(fields[6]))),
    _ => Err(CronError(format!("expected 5, 6, or 7 cron fields, found {count}"))),
  }
}
#[cold]
fn split_cron_fields_unicode(expanded: &str) -> Result<(bool, [&str; 6], Option<&str>), CronError> {
  let mut it = expanded.split_whitespace();
  match std::array::from_fn::<_, 8, _>(|_| it.next()) {
    [Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _, _] => Ok((true, ["0", m, h, d, mo, dw], None)),
    [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _] => Ok((false, [s, m, h, d, mo, dw], None)),
    [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), Some(yr), None] => Ok((false, [s, m, h, d, mo, dw], Some(yr))),
    _ => Err(CronError(format!("expected 5, 6, or 7 cron fields, found {}", expanded.split_whitespace().count()))),
  }
}
impl CronSchedule {
  pub fn parse(expr: &str) -> Result<Self, CronError> {
    ensure!(expr.len() <= MAX_CRON_EXPR_BYTES, CronError(format!("cron expression length {} exceeds maximum of {MAX_CRON_EXPR_BYTES} bytes", expr.len())));
    let trimmed = expr.trim();
    ensure!(!trimmed.is_empty(), CronError("cron expression is empty".into()));
    let (second, minute, hour, dom, month, dow, dow_nth, year, mut flags) = if let Some(p) = trimmed.strip_prefix('@') {
      let (s, m, h, dm, mo, dw, fl) = lookup_preset(p).ok_or_else(|| CronError(format!("unknown cron preset: {trimmed}")))?;
      (s, m, h, dm, mo, dw, 0u64, [0u64; 3], fl)
    } else {
      let (five, [s, m, h, d, mo, dw], yr) = split_cron_fields(trimmed)?;
      let (second, minute, hour, month) = (if five { 1 } else { parse_mask(s, 0, 0, 59)? }, parse_mask(m, 1, 0, 59)?, parse_mask(h, 2, 0, 23)? as u32, parse_mask(mo, F_MON, 1, 12)? as u16);
      let ((dom, dom_flags), (dow, dow_nth, dow_flags)) = (parse_dom(d)?, parse_dow(dw)?);
      let year = yr.map_or(Ok([0u64; 3]), parse_year)?;
      let flags = dom_flags | dow_flags;
      ensure!(
        !(flags & DOM_WILD == 0 && flags & DOW_WILD != 0 && (month & 0x15AA) == 0)
          || MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (flags & DOM_LW != 0 || ((dom[0] | dom[2]) & valid_days(md)) != 0 || (dom[1] & ((1u32 << md) - 1)) != 0)),
        CronError("cron month and day-of-month combination can never occur".into())
      );
      (second, minute, hour, dom, month, dow, dow_nth, year, flags)
    };
    let year_wild = year == [0; 3];
    let mut uniform_period = compute_uniform_period(second, minute, hour);
    if year_wild && month == ALL_MONTHS_MASK && (flags & ALL_DAYS_WILD) == ALL_DAYS_WILD {
      flags |= FLAG_ALL_WILD;
      (second == ALL_60_MASK && minute == ALL_60_MASK && hour == ALL_24_MASK).then(|| (flags, uniform_period) = (flags | FLAG_EVERY_SEC, 1));
    } else if year_wild && month == ALL_MONTHS_MASK && (flags & DOM_WILD) != 0 && (flags & DOW_WILD) == 0 && dow_nth == 0 && dow[1] == 0 && (dow[0] & 0x7F) != 0 {
      flags |= FLAG_DOW_ONLY;
    }
    flags |= (u8::from((flags & DOM_WILD) == 0 && (flags & DOW_WILD) != 0 && (flags & DOM_LW) == 0 && dom[1] == 0 && dom[2] == 0) * FLAG_DOM_SIMPLE)
      | (u8::from(second.count_ones() == 1 && minute.count_ones() == 1 && hour.count_ones() == 1) * FLAG_SINGLE_TOD);
    let (first_sec, first_min, first_hour) = (second.trailing_zeros() as u8, minute.trailing_zeros() as u8, hour.trailing_zeros() as u8);
    let first_ms = u32::from(first_min) * 60 + u32::from(first_sec);
    let recip = if matches!(uniform_period, 0 | 1 | 86_400) { 0 } else { (u64::MAX / u64::from(uniform_period)).wrapping_add(1) };
    Ok(Self {
      m: (second, minute, hour, dom, month, dow, dow_nth),
      year,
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
    match &self.timezone {
      CronTimeZone::Utc => self.next_local_secs_at_or_after(next),
      CronTimeZone::FixedOffset(off) => self.next_local_secs_at_or_after(next.checked_add(i64::from(*off))?)?.checked_sub(i64::from(*off)),
      CronTimeZone::Dst(rule) => self.next_utc_secs_segmented(next, i64::from(rule.max_offset_secs()), |u| rule.segment_at_utc(u)),
      CronTimeZone::Iana(tz) => self.next_utc_secs_segmented(next, i64::from(tz.max_offset_secs()), |u| tz.segment_at_utc(u)),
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
  fn next_utc_secs_segmented(&self, mut cur_utc: i64, max_off: i64, segment_at: impl Fn(i64) -> Option<crate::tz::OffsetSegment>) -> Option<i64> {
    for _ in 0..128 {
      let seg = segment_at(cur_utc)?;
      let (off, prev_off, next_off) = (i64::from(seg.2), i64::from(seg.3), i64::from(seg.4));
      if cur_utc == seg.0 && off > prev_off && self.dst_policy.gap == DstGapPolicy::ShiftForward {
        ret_if!(self.next_local_secs_at_or_after(seg.0.checked_add(prev_off)?)?.lt(&seg.0.checked_add(off)?), Some(seg.0));
      }
      let fold_second = self.dst_policy.fold == DstFoldPolicy::Second;
      let fold_start = (next_off < off).then(|| seg.1.checked_sub(off - next_off)).flatten();
      if fold_second && fold_start.is_some_and(|s| cur_utc >= s) {
        cur_utc = seg.1;
        continue;
      }
      let local_start =
        if off < prev_off && cur_utc < seg.0.checked_add(prev_off - off)? && self.dst_policy.fold == DstFoldPolicy::First { seg.0.checked_add(prev_off)? } else { cur_utc.checked_add(off)? };
      let cand_local = self.next_local_secs_at_or_after(local_start)?;
      let cand_utc = cand_local.checked_sub(off)?;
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
    let year_constrained = self.year != [0; 3];
    let (leap0, month_start_days) = (is_leap_year(y0), days - i64::from(dom - 1));
    if (!year_constrained || has_year(self.year, y0)) && (self.m.4 & (1 << mon)) != 0 {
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
    let (sy, sm, mut year_start) = if year_constrained && !has_year(self.year, y0) {
      let y = next_year(self.year, y0)?;
      (y, 1, days_from_year_start(y))
    } else if (self.m.4 & (1 << mon)) != 0 {
      if mon < 12 { (y0, mon + 1, y0_start) } else { (y0.checked_add(1)?, 1, y0_start.checked_add(365 + i64::from(leap0))?) }
    } else {
      (y0, mon, y0_start)
    };
    if year_constrained {
      let mut y = next_year(self.year, sy)?;
      loop {
        let leap = is_leap_year(y);
        let ys = if y == y0 { y0_start } else { days_from_year_start(y) };
        let (cum, mut mc) = (&CUM_DAYS[usize::from(leap)], if y == sy { sm } else { 1 });
        while let Some(mo) = next_bit(u64::from(self.m.4), mc) {
          let d1 = ys.checked_add(i64::from(cum[usize::from(mo - 1)]))?;
          let dm = self.day_mask_with_start(leap, mo, d1);
          ret_if!(dm != 0, d1.checked_add(i64::from(dm.trailing_zeros() as u8 - 1))?.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(self.f.1)));
          mc = mo + 1;
        }
        y = next_year(self.year, y + 1)?;
      }
    }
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
  pub fn utc_offset_secs(&self) -> i32 {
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
#[derive(Deserialize)]
struct Wire {
  #[serde(deserialize_with = "de_bounded_cow")]
  expression: Cow<'static, str>,
  #[cfg(feature = "cron-tz")]
  timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
}
#[derive(Serialize)]
struct WireRef<'a> {
  expression: &'a str,
  #[cfg(feature = "cron-tz")]
  timezone: &'a CronTimeZone,
  #[cfg(feature = "cron-tz")]
  dst_policy: DstPolicy,
  #[cfg(not(feature = "cron-tz"))]
  utc_offset_secs: i32,
}
impl Serialize for CronSchedule {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    WireRef {
      expression: self.expression.as_str(),
      #[cfg(feature = "cron-tz")]
      timezone: &self.timezone,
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
    let (cmax, mut mask, mut v) = (if is_dow { 6 } else { max }, 0u64, min);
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
fn parse_year(raw: &str) -> Result<[u64; 3], CronError> {
  ret_if!(raw == "*", Ok([0; 3]));
  let mut mask = [0u64; 3];
  for_each_item(raw, F_YEAR, |item| {
    let (base, step) = match item.split_once('/') {
      Some((l, r)) if !l.is_empty() && !r.is_empty() && !r.contains('/') => {
        let s = parse_u32(r, F_YEAR, item)?;
        ensure!(s > 0, CronError("step value must be > 0 in year field".into()));
        (l, Some(s))
      }
      Some(_) => return Err(invalid_tok(item, F_YEAR)),
      None => (item, None),
    };
    let (start, end) = match base.split_once('-') {
      None if base == "*" => (YEAR_MIN, YEAR_MAX),
      Some((a, b)) if !a.is_empty() && !b.is_empty() && !b.contains('-') => {
        let (s, e) = (parse_range(a, F_YEAR, item, YEAR_MIN, YEAR_MAX, "year")?, parse_range(b, F_YEAR, item, YEAR_MIN, YEAR_MAX, "year")?);
        ensure!(s <= e, CronError(format!("year range {s}-{e} cannot wrap around")));
        (s, e)
      }
      Some(_) => return Err(invalid_tok(item, F_YEAR)),
      None => {
        let a = parse_range(base, F_YEAR, item, YEAR_MIN, YEAR_MAX, "year")?;
        (a, if step.is_none() { a } else { YEAR_MAX })
      }
    };
    let (step, mut y) = (step.unwrap_or(1), start);
    while y <= end {
      let bit = (y - YEAR_MIN) as usize;
      mask[bit >> 6] |= 1u64 << (bit & 63);
      let Some(ny) = y.checked_add(step) else { break };
      y = ny;
    }
    Ok(())
  })?;
  Ok(mask)
}
#[inline]
fn has_year(mask: [u64; 3], y: i64) -> bool {
  if !(i64::from(YEAR_MIN)..=i64::from(YEAR_MAX)).contains(&y) {
    return false;
  }
  let bit = (y - i64::from(YEAR_MIN)) as usize;
  (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}
#[inline]
fn next_year(mask: [u64; 3], from: i64) -> Option<i64> {
  ret_if!(from > i64::from(YEAR_MAX), None);
  let start = (from.max(i64::from(YEAR_MIN)) - i64::from(YEAR_MIN)) as usize;
  let (mut w, mut b) = (start >> 6, start & 63);
  while w < 3 {
    let bits = mask[w] >> b;
    if bits != 0 {
      return Some(i64::from(YEAR_MIN) + ((w << 6) + b + bits.trailing_zeros() as usize) as i64);
    }
    w += 1;
    b = 0;
  }
  None
}
#[inline]
fn days_from_year_start(year: i64) -> i64 {
  let y = year - 1;
  let era = div_euclid_pos(y, 400);
  let yoe = (y - era * 400) as u64;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + 306;
  era * 146_097 + doe as i64 - 719_468
}
fn parse_u32(s: &str, field: u8, full: &str) -> Result<u32, CronError> {
  (!s.starts_with('+')).then(|| s.parse::<u32>().ok()).flatten().ok_or_else(|| invalid_tok(full, field))
}
#[inline]
pub(crate) fn div_euclid_pos(v: i64, d: i64) -> i64 {
  if v >= 0 { (v as u64 / d as u64) as i64 } else { v.div_euclid(d) }
}
#[inline]
pub(crate) fn dow_from_days(days: i64) -> u8 {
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
pub(crate) const fn is_leap_year(y: i64) -> bool {
  (y & 3) == 0 && (y % 100 != 0 || y % 400 == 0)
}
const fn valid_days(dim: u8) -> u32 {
  ((1u64 << (dim as u32 + 1)) - 2) as u32
}
pub(crate) const fn days_in_month_leap(leap: bool, m: u8) -> u8 {
  if m == 2 { 28 + leap as u8 } else { MAX_D[(m - 1) as usize] }
}
#[inline(always)]
const fn fastmod_u32(n: u32, d: u32, recip: u64) -> u32 {
  (((recip.wrapping_mul(n as u64) as u128) * (d as u128)) >> 64) as u32
}
const fn pack3(b: &[u8; 3]) -> u32 {
  u32::from_le_bytes([b[0], b[1], b[2], 0])
}
