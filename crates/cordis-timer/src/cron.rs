//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).

use std::{fmt, str::FromStr};

use cordis_core::civil_from_days;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const SECS_PER_DAY: i64 = 86_400;
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;
pub const MAX_CRON_EXPR_BYTES: usize = 1024;
pub const MAX_CRON_FIELD_SEGMENTS: usize = 64;
const MAX_CRON_ERROR_BYTES: usize = 4096;
const DOM_WILD: u8 = 1;
const DOW_WILD: u8 = 2;
const DOM_LW: u8 = 4;
const ALL_DAYS_WILD: u8 = DOM_WILD | DOW_WILD;
const ALL_MONTHS_MASK: u16 = 0x1FFE; // bits 1..=12
const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const PRESETS: [(&str, &str); 7] =
  [("yearly", "0 0 0 1 1 *"), ("annually", "0 0 0 1 1 *"), ("monthly", "0 0 0 1 * *"), ("weekly", "0 0 0 * * 0"), ("daily", "0 0 0 * * *"), ("midnight", "0 0 0 * * *"), ("hourly", "0 0 * * * *")];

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
  expression: String,
  second: u64,
  minute: u64,
  dow_nth: u64,
  hour: u32,
  dom: [u32; 3], // [exact, last_offsets, nearest_weekday]
  utc_offset_secs: i32,
  month: u16,
  dow: [u8; 2], // [exact, last]
  flags: u8,
  first_sec: u8,
  first_min: u8,
  first_hour: u8,
}

impl CronSchedule {
  pub fn parse(expr: &str) -> Result<Self, CronError> {
    if expr.len() > MAX_CRON_EXPR_BYTES {
      return Err(CronError(format!("cron expression length {} exceeds maximum of {MAX_CRON_EXPR_BYTES} bytes", expr.len())));
    }
    let trimmed = expr.trim();
    let expanded = match trimmed.strip_prefix('@') {
      _ if trimmed.is_empty() => return Err(CronError("cron expression is empty".into())),
      Some(p) => PRESETS.iter().find(|(k, _)| k.eq_ignore_ascii_case(p)).ok_or_else(|| CronError(format!("unknown cron preset: {trimmed}")))?.1,
      None => trimmed,
    };
    let mut it = expanded.split_whitespace();
    let [s, m, h, d, mo, dw] = match std::array::from_fn::<_, 7, _>(|_| it.next()) {
      [Some(m), Some(h), Some(d), Some(mo), Some(dw), None, _] => ["0", m, h, d, mo, dw],
      [Some(s), Some(m), Some(h), Some(d), Some(mo), Some(dw), None] => [s, m, h, d, mo, dw],
      _ => return Err(CronError(format!("expected 5 or 6 cron fields, found {}", expanded.split_whitespace().count()))),
    };
    let second = parse_mask(s, FieldKind::Second, 0, 59)?;
    let minute = parse_mask(m, FieldKind::Minute, 0, 59)?;
    let hour = parse_mask(h, FieldKind::Hour, 0, 23)? as u32;
    let month = parse_mask(mo, FieldKind::Month, 1, 12)? as u16;
    let (dom, dom_flags) = parse_dom(d)?;
    let (dow, dow_nth, dow_flags) = parse_dow(dw)?;
    let flags = dom_flags | dow_flags;
    if flags & DOM_WILD == 0
      && flags & DOW_WILD != 0
      && !MAX_D.iter().enumerate().any(|(i, &md)| (month & (1 << (i + 1))) != 0 && (flags & DOM_LW != 0 || ((dom[0] | dom[2]) & valid_days(md)) != 0 || (dom[1] & ((1u32 << md) - 1)) != 0))
    {
      return Err(CronError("cron month and day-of-month combination can never occur".into()));
    }
    Ok(Self {
      expression: trimmed.to_owned(),
      second,
      minute,
      dow_nth,
      hour,
      dom,
      utc_offset_secs: 0,
      month,
      dow,
      flags,
      first_sec: second.trailing_zeros() as u8,
      first_min: minute.trailing_zeros() as u8,
      first_hour: hour.trailing_zeros() as u8,
    })
  }
  pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
    let mut schedule = Self::parse(expr)?;
    schedule.utc_offset_secs = check_utc_offset(utc_offset_secs)?;
    Ok(schedule)
  }
  pub const fn utc_offset_secs(&self) -> i32 {
    self.utc_offset_secs
  }
  pub fn expression(&self) -> &str {
    &self.expression
  }
  pub fn next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64> {
    let off = i64::from(self.utc_offset_secs);
    self.next_local_secs_at_or_after(after_unix_secs.checked_add(1)?.checked_add(off)?)?.checked_sub(off)
  }
  pub fn next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64> {
    self.next_utc_secs_after(after_unix_millis.div_euclid(1_000))?.checked_mul(1_000)
  }
  #[inline]
  fn next_hms_same_day(&self, h: u8, m: u8, s: u8) -> Option<(u8, u8, u8)> {
    let h_ok = (self.hour & (1u32 << h)) != 0;
    if h_ok {
      if (self.minute & (1u64 << m)) != 0
        && let Some(ns) = next_bit(self.second, s)
      {
        return Some((h, m, ns));
      }
      if let Some(nm) = next_bit(self.minute, m + 1) {
        return Some((h, nm, self.first_sec));
      }
    }
    next_bit(u64::from(self.hour), h + 1).map(|nh| (nh, self.first_min, self.first_sec))
  }
  fn next_local_secs_at_or_after(&self, local_secs: i64) -> Option<i64> {
    let (days, h, m, s) = split_local(local_secs);
    let (fs, fm, fh) = (self.first_sec, self.first_min, self.first_hour);
    // O(1) calendar-free fast path when all months and all days match.
    if self.month == ALL_MONTHS_MASK && (self.flags & ALL_DAYS_WILD) == ALL_DAYS_WILD {
      return if let Some((nh, nm, ns)) = self.next_hms_same_day(h, m, s) { compose_secs(days, nh, nm, ns) } else { compose_secs(days.checked_add(1)?, fh, fm, fs) };
    }
    let (y0, mon, dom) = civil_from_days(days);
    let month_start_days = days - i64::from(dom - 1);
    let (sy, sm, sd, cached_dm) = if (self.month & (1 << mon)) != 0 {
      let dm = self.day_mask_with_start(y0, mon, Some(month_start_days));
      if (dm & (1 << dom)) != 0 {
        if let Some((nh, nm, ns)) = self.next_hms_same_day(h, m, s) {
          return compose_secs(days, nh, nm, ns);
        }
        if let Some(d) = next_bit(u64::from(dm), dom + 1) {
          return compose_secs(month_start_days + i64::from(d - 1), fh, fm, fs);
        }
        let (ny, nm) = if mon < 12 { (y0, mon + 1) } else { (y0.checked_add(1)?, 1) };
        (ny, nm, 1, None)
      } else {
        if let Some(d) = next_bit(u64::from(dm), dom) {
          return compose_secs(month_start_days + i64::from(d - 1), fh, fm, fs);
        }
        let (ny, nm) = if mon < 12 { (y0, mon + 1) } else { (y0.checked_add(1)?, 1) };
        (ny, nm, 1, None)
      }
    } else {
      (y0, mon, dom, None)
    };
    for y in sy..=sy.saturating_add(40) {
      let mut mc = if y == sy { sm } else { 1 };
      while let Some(mo) = next_bit(u64::from(self.month), mc) {
        let dm = if y == sy && mo == sm { cached_dm.unwrap_or_else(|| self.day_mask_with_start(y, mo, None)) } else { self.day_mask_with_start(y, mo, None) };
        if let Some(d) = next_bit(u64::from(dm), if y == sy && mo == sm { sd } else { 1 }) {
          return compose_secs(days_from_civil(y, mo, d), fh, fm, fs);
        }
        mc = mo + 1;
      }
    }
    None
  }
  fn day_mask_with_start(&self, y: i64, m: u8, known_first_days: Option<i64>) -> u32 {
    let dim = days_in_month(y, m);
    let (valid, dom_w, dow_w) = (valid_days(dim), self.flags & DOM_WILD != 0, self.flags & DOW_WILD != 0);
    if dim == 0 || (dom_w && dow_w) {
      return valid;
    }
    let first = if !dow_w || self.flags & DOM_LW != 0 || self.dom[2] != 0 {
      let d1 = known_first_days.unwrap_or_else(|| days_from_civil(y, m, 1));
      ((d1 + 4).rem_euclid(7)) as u8
    } else {
      0
    };
    let dom = if dom_w {
      0
    } else {
      let w = self.dom[2] & valid;
      (self.dom[0] & valid)
        | if self.dom[1] != 0 { (self.dom[1].reverse_bits() >> (31 - dim)) & valid } else { 0 }
        | if self.flags & DOM_LW != 0 { 1u32 << (dim - [2, 0, 0, 0, 0, 0, 1][((first + dim - 1) % 7) as usize]) } else { 0 }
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
  utc_offset_secs: i32,
}
impl Serialize for CronSchedule {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    Wire { expression: std::borrow::Cow::Borrowed(&self.expression), utc_offset_secs: self.utc_offset_secs }.serialize(s)
  }
}
impl<'de> Deserialize<'de> for CronSchedule {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let w = Wire::deserialize(d)?;
    Self::parse_with_offset(&w.expression, w.utc_offset_secs).map_err(serde::de::Error::custom)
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
fn parse_dom(raw: &str) -> Result<([u32; 3], u8), CronError> {
  if matches!(raw, "*" | "?") {
    return Ok(([0; 3], DOM_WILD));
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
fn parse_dow(raw: &str) -> Result<([u8; 2], u64, u8), CronError> {
  if matches!(raw, "*" | "?") {
    return Ok(([0; 2], 0, DOW_WILD));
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
  if raw == "*" {
    return Ok(((1u64 << (max - min + 1)) - 1) << min);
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
  if let [a, b, c] = tok.as_bytes() {
    match field {
      FieldKind::Month => {
        let up = [a.to_ascii_uppercase(), b.to_ascii_uppercase(), c.to_ascii_uppercase()];
        let m = match &up {
          b"JAN" => 1,
          b"FEB" => 2,
          b"MAR" => 3,
          b"APR" => 4,
          b"MAY" => 5,
          b"JUN" => 6,
          b"JUL" => 7,
          b"AUG" => 8,
          b"SEP" => 9,
          b"OCT" => 10,
          b"NOV" => 11,
          b"DEC" => 12,
          _ => 0,
        };
        if m != 0 {
          return Ok(m);
        }
      }
      FieldKind::Dow => {
        let up = [a.to_ascii_uppercase(), b.to_ascii_uppercase(), c.to_ascii_uppercase()];
        let d = match &up {
          b"SUN" => 0,
          b"MON" => 1,
          b"TUE" => 2,
          b"WED" => 3,
          b"THU" => 4,
          b"FRI" => 5,
          b"SAT" => 6,
          _ => 8,
        };
        if d < 7 {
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

const fn valid_days(dim: u8) -> u32 {
  ((1u64 << (dim as u32 + 1)) - 2) as u32
}
fn split_local(local: i64) -> (i64, u8, u8, u8) {
  let (days, sod) = (local.div_euclid(SECS_PER_DAY), local.rem_euclid(SECS_PER_DAY) as u32);
  (days, (sod / 3600) as u8, ((sod % 3600) / 60) as u8, (sod % 60) as u8)
}
fn rot7(dw: u8, first: u8) -> u32 {
  u32::from(((dw >> first) | (dw << (7 - first))) & 0x7F)
}
fn dow_days(first: u8, valid: u32, dw: u8) -> u32 {
  let r = rot7(dw, first);
  ((r | (r << 7) | (r << 14) | (r << 21) | (r << 28)) << 1) & valid
}
fn next_bit(mask: u64, from: u8) -> Option<u8> {
  let s = if from < 64 { mask >> from } else { 0 };
  (s != 0).then(|| from + s.trailing_zeros() as u8)
}
fn compose_secs(days: i64, h: u8, m: u8, s: u8) -> Option<i64> {
  days.checked_mul(SECS_PER_DAY)?.checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s))
}
fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = (if y >= 0 { y } else { y - 399 }) / 400;
  let yoe = (y - era * 400) as u64;
  let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
  era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468
}
const fn days_in_month(y: i64, m: u8) -> u8 {
  match m {
    2 => 28 + ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) as u8,
    1..=12 => MAX_D[(m - 1) as usize],
    _ => 0,
  }
}
