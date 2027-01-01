//! Zero-dependency bitmask cron parser and O(1) UTC next-run calculator (WASM-compatible).
mod next;
mod parse;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{borrow::Cow, fmt, str::FromStr};

pub(crate) const SECS_PER_DAY: i64 = 86_400;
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

#[cfg(feature = "cron-tz")]
pub const MAX_TIMEZONE_BYTES: usize = 128;

pub(super) const MAX_D: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
pub(crate) const CUM_DAYS: [[u16; 12]; 2] = [[0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334], [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335]];

pub(crate) fn de_bounded_string<'de, const MAX: usize, T: From<String>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
  let s = String::deserialize(d)?;
  (s.len() <= MAX).then(|| T::from(s)).ok_or_else(|| serde::de::Error::custom(format!("string length exceeds maximum of {MAX} bytes")))
}

pub(crate) fn de_bounded_vec<'de, T: Deserialize<'de>, const MAX: usize, D: Deserializer<'de>>(d: D) -> Result<Vec<T>, D::Error> {
  struct V<T, const MAX: usize>(std::marker::PhantomData<T>);
  impl<'de, T: Deserialize<'de>, const MAX: usize> serde::de::Visitor<'de> for V<T, MAX> {
    type Value = Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "a sequence of at most {MAX} elements")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let hint = seq.size_hint().unwrap_or(0);
      ensure!(hint <= MAX, serde::de::Error::custom(format!("sequence length {hint} exceeds maximum of {MAX}")));
      let mut out = Vec::with_capacity(hint.min(64));
      while let Some(item) = seq.next_element()? {
        ensure!(out.len() < MAX, serde::de::Error::custom(format!("sequence length exceeds maximum of {MAX}")));
        out.push(item);
      }
      Ok(out)
    }
  }
  d.deserialize_seq(V::<T, MAX>(std::marker::PhantomData))
}

pub(crate) fn check_utc_offset(off: i32) -> Result<i32, CronError> {
  (MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&off).then_some(off).ok_or_else(|| CronError(format!("UTC offset {off}s out of range ({MIN_UTC_OFFSET_SECS}..={MAX_UTC_OFFSET_SECS})")))
}

pub(crate) fn cron_err(msg: String) -> CronError {
  CronError(msg)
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

#[cfg(feature = "cron-tz")]
pub use crate::tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, IanaZone};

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
  #[cfg(not(feature = "cron-tz"))]
  pub(super) utc_offset_secs: i32,
  #[cfg(feature = "cron-tz")]
  pub(super) timezone: CronTimeZone,
  #[cfg(feature = "cron-tz")]
  pub(super) dst_policy: DstPolicy,
  pub(super) expression: ExprText,
}

impl CronSchedule {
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

  /// Converts this cron schedule into a [`crate::trigger::CustomTrigger`].
  pub fn into_custom(self) -> crate::trigger::CustomTrigger {
    crate::trigger::CustomTrigger::new(self)
  }
}

impl From<CronSchedule> for crate::trigger::CustomTrigger {
  fn from(schedule: CronSchedule) -> Self {
    schedule.into_custom()
  }
}

impl crate::trigger::Trigger for CronSchedule {
  fn next_fire_ms(&self, ctx: &crate::trigger::TriggerContext) -> Option<i64> {
    self.next_utc_millis_after(ctx.last_scheduled_ms.unwrap_or_else(|| ctx.now_ms.saturating_sub(1)))
  }

  #[cfg(feature = "cron-tz")]
  fn apply_timezone_options(&self, timezone: Option<&CronTimeZone>, dst_policy: Option<DstPolicy>) -> Result<Option<crate::trigger::CustomTrigger>, CronError> {
    ret_if!(timezone.is_none() && dst_policy.is_none(), Ok(None));
    let mut updated = self.clone();
    if let Some(tz) = timezone {
      updated = updated.with_timezone(tz.clone())?;
    }
    if let Some(policy) = dst_policy {
      updated = updated.with_dst_policy(policy);
    }
    Ok(Some(updated.into_custom()))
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

#[derive(Serialize, Deserialize)]
struct Wire<'a, #[cfg(feature = "cron-tz")] T> {
  #[serde(deserialize_with = "de_bounded_string::<MAX_CRON_EXPR_BYTES, _, _>")]
  expression: Cow<'a, str>,
  #[cfg(feature = "cron-tz")]
  timezone: T,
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
    #[cfg(feature = "cron-tz")]
    let w = Wire::<CronTimeZone>::deserialize(d)?;
    #[cfg(not(feature = "cron-tz"))]
    let w = Wire::deserialize(d)?;
    #[cfg(feature = "cron-tz")]
    let res = Self::parse_with_timezone(&w.expression, w.timezone).map(|s| s.with_dst_policy(w.dst_policy));
    #[cfg(not(feature = "cron-tz"))]
    let res = Self::parse_with_offset(&w.expression, w.utc_offset_secs);
    res.map_err(serde::de::Error::custom)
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
