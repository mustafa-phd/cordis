//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).
mod next;
mod parse;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{borrow::Cow, fmt, str::FromStr};

pub(super) const SECS_PER_DAY: i64 = 86_400;
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;
pub const MAX_CRON_EXPR_BYTES: usize = 1024;
pub const MAX_CRON_FIELD_SEGMENTS: usize = 64;

pub(super) const DOM_WILD: u8 = 1;
pub(super) const DOW_WILD: u8 = 2;
pub(super) const DOM_LW: u8 = 4;
pub(super) const ALL_DAYS_WILD: u8 = 3;
pub(super) const FLAG_ALL_WILD: u8 = 8;
pub(super) const FLAG_DOW_ONLY: u8 = 16;
pub(super) const FLAG_DOM_SIMPLE: u8 = 32;
pub(super) const FLAG_EVERY_SEC: u8 = 64;
pub(super) const FLAG_SINGLE_TOD: u8 = 128;
pub(super) const ALL_MONTHS_MASK: u16 = 0x1FFE;
pub(super) const ALL_60_MASK: u64 = (1u64 << 60) - 1;
pub(super) const ALL_24_MASK: u32 = (1u32 << 24) - 1;
pub(super) const YEAR_MIN: u32 = 1970;
pub(super) const YEAR_MAX: u32 = 2099;

pub(super) const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
pub(super) const CUM_DAYS: [[u16; 12]; 2] = [[0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334], [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335]];

pub(crate) fn de_bounded_string<'de, const MAX: usize, T: From<String>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
  let s = String::deserialize(d)?;
  (s.len() <= MAX).then(|| T::from(s)).ok_or_else(|| serde::de::Error::custom(format!("string length exceeds maximum of {MAX} bytes")))
}

fn check_utc_offset(off: i32) -> Result<i32, CronError> {
  (MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&off).then_some(off).ok_or_else(|| CronError(format!("UTC offset {off}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})")))
}

define_string_error!(
  pub struct CronError;
);

#[derive(Clone, PartialEq, Eq)]
pub(super) enum ExprText {
  Inline(u8, [u8; 30]),
  Heap(Box<str>),
}
impl ExprText {
  pub(super) fn new(s: &str) -> Self {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CronMasks {
  pub(super) second: u64,
  pub(super) minute: u64,
  pub(super) hour: u32,
  pub(super) dom: [u32; 3],
  pub(super) month: u16,
  pub(super) dow: [u8; 2],
  pub(super) dow_nth: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CronFastPath {
  pub(super) uniform_recip: u64,
  pub(super) first_sod: u32,
  pub(super) first_ms: u32,
  pub(super) uniform_period: u32,
  pub(super) flags: u8,
  pub(super) first_sec: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
  pub(super) m: CronMasks,
  // [0; 3] means unconstrained (`*`), otherwise bit (year - 1970) in 1970..=2099
  pub(super) year: [u64; 3],
  pub(super) f: CronFastPath,
  pub(super) utc_offset_secs: i32,
  pub(super) expression: ExprText,
}

impl CronSchedule {
  pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError> {
    let mut s = Self::parse(expr)?;
    s.utc_offset_secs = check_utc_offset(utc_offset_secs)?;
    Ok(s)
  }

  pub fn expression(&self) -> &str {
    self.expression.as_str()
  }

  pub const fn utc_offset_secs(&self) -> i32 {
    self.utc_offset_secs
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

#[derive(Serialize, Deserialize)]
struct Wire<'a> {
  #[serde(deserialize_with = "de_bounded_string::<MAX_CRON_EXPR_BYTES, _, _>")]
  expression: Cow<'a, str>,
  utc_offset_secs: i32,
}

impl Serialize for CronSchedule {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    Wire { expression: Cow::Borrowed(self.expression.as_str()), utc_offset_secs: self.utc_offset_secs }.serialize(s)
  }
}

impl<'de> Deserialize<'de> for CronSchedule {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let w = Wire::deserialize(d)?;
    Self::parse_with_offset(&w.expression, w.utc_offset_secs).map_err(serde::de::Error::custom)
  }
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
pub(crate) fn next_dow_delta(mask: u8, dow: u8) -> i64 {
  let m = u32::from(mask & 0x7F);
  i64::from(((m | (m << 7)) >> (dow + 1)).trailing_zeros()) + 1
}

pub(crate) const fn is_leap_year(y: i64) -> bool {
  (y & 3) == 0 && (y % 100 != 0 || y % 400 == 0)
}

pub(super) const fn valid_days(dim: u8) -> u32 {
  ((1u64 << (dim as u32 + 1)) - 2) as u32
}

pub(crate) const fn days_in_month_leap(leap: bool, m: u8) -> u8 {
  if m == 2 { 28 + leap as u8 } else { MAX_D[(m - 1) as usize] }
}
