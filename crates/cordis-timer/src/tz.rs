//! Zero-dependency TZif v2/v3 and POSIX timezone parser (WASM-compatible).
use crate::cron::{CUM_DAYS, CronError, MAX_TIMEZONE_BYTES, SECS_PER_DAY, check_utc_offset, cron_err, days_in_month_leap, de_bounded_string, div_euclid_pos, dow_from_days, is_leap_year};
use cordis_core::civil_from_days;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
#[cfg(not(target_arch = "wasm32"))]
use std::collections::VecDeque;
use std::{borrow::Cow, fmt, str::FromStr, sync::Arc};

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
#[derive(Clone, Copy)]
pub(crate) struct OffsetSegment(pub(crate) i64, pub(crate) i64, pub(crate) i32, pub(crate) i32, pub(crate) i32);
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
  pub fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    self.segment_at_utc(utc_secs).map_or(self.std_offset_secs, |seg| seg.2)
  }
  #[inline]
  fn pair_in_year(self, year_start: i64, leap: bool) -> Option<(i64, i64)> {
    Some((self.start.utc_secs_in_year_with_start(year_start, leap, self.std_offset_secs)?, self.end.utc_secs_in_year_with_start(year_start, leap, self.dst_offset_secs)?))
  }
  #[inline]
  pub(crate) fn segment_at_utc(self, utc_secs: i64) -> Option<OffsetSegment> {
    let days = div_euclid_pos(utc_secs, SECS_PER_DAY);
    let (year, mon, day) = civil_from_days(days);
    let leap = is_leap_year(year);
    let year_start = days - i64::from(CUM_DAYS[usize::from(leap)][usize::from(mon - 1)]) - i64::from(day - 1);
    let (s0, e0) = self.pair_in_year(year_start, leap)?;
    let (lp, ln) = (is_leap_year(year.checked_sub(1)?), is_leap_year(year.checked_add(1)?));
    let ((sp, ep), (sn, en), so, doff) =
      (self.pair_in_year(year_start.checked_sub(365 + i64::from(lp))?, lp)?, self.pair_in_year(year_start.checked_add(365 + i64::from(leap))?, ln)?, self.std_offset_secs, self.dst_offset_secs);
    let mut tr = [(sp, so, doff), (ep, doff, so), (s0, so, doff), (e0, doff, so), (sn, so, doff), (en, doff, so)];
    tr.sort_unstable_by_key(|&(t, _, _)| t);
    tr.windows(2).find(|w| w[0].0 < w[1].0 && utc_secs >= w[0].0 && utc_secs < w[1].0).map(|w| OffsetSegment(w[0].0, w[1].0, w[0].2, w[0].1, w[1].2))
  }
  fn validate(self) -> Result<Self, CronError> {
    Self::new(self.std_offset_secs, self.dst_offset_secs, self.start, self.end)
  }
}
#[cfg(not(target_arch = "wasm32"))]
const MAX_TZIF_BYTES: usize = 65_536;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CACHED_TZIF_ZONES: usize = 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_NEGATIVE_TZIF_ZONES: usize = 1024;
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
    match &self.footer {
      Some(CronTimeZone::Utc) => 0,
      Some(CronTimeZone::FixedOffset(off)) => *off,
      _ => fallback,
    }
  }
  fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    self.segment_at_utc(utc_secs).map_or(self.std_offset_secs, |seg| seg.2)
  }
  pub(crate) fn segment_at_utc(&self, utc_secs: i64) -> Option<OffsetSegment> {
    const MIN_BOUND: i64 = i64::MIN / 2;
    const MAX_BOUND: i64 = i64::MAX / 2;
    let n = self.transitions.len();
    if n == 0 {
      return match &self.footer {
        Some(CronTimeZone::Dst(rule)) => rule.segment_at_utc(utc_secs),
        _ => {
          let off = self.footer_fixed_offset(self.initial_offset);
          Some(OffsetSegment(MIN_BOUND, MAX_BOUND, off, off, off))
        }
      };
    }
    if utc_secs < self.transitions[0] {
      let off = self.initial_offset;
      return Some(OffsetSegment(MIN_BOUND, self.transitions[0], off, off, self.offset_at_index(0)));
    }
    let last_t = self.transitions[n - 1];
    if utc_secs >= last_t {
      let last_off = self.offset_at_index(n - 1);
      let prev_off = if n >= 2 { self.offset_at_index(n - 2) } else { self.initial_offset };
      return match &self.footer {
        Some(CronTimeZone::Dst(rule)) => {
          let mut seg = rule.segment_at_utc(utc_secs)?;
          if seg.0 < last_t {
            seg.0 = last_t;
            seg.2 = last_off;
            seg.3 = prev_off;
          }
          Some(seg)
        }
        _ => {
          let off = self.footer_fixed_offset(last_off);
          Some(OffsetSegment(last_t, MAX_BOUND, off, prev_off, off))
        }
      };
    }
    let idx = self.transitions.partition_point(|&t| t <= utc_secs) - 1;
    let off = self.offset_at_index(idx);
    let prev_off = if idx == 0 { self.initial_offset } else { self.offset_at_index(idx - 1) };
    let next_off = self.offset_at_index(idx + 1);
    Some(OffsetSegment(self.transitions[idx], self.transitions[idx + 1], off, prev_off, next_off))
  }
}
#[derive(Clone)]
pub struct IanaZone(Arc<TzifZone>);
impl IanaZone {
  pub fn name(&self) -> &str {
    &self.0.name
  }
  pub(crate) fn max_offset_secs(&self) -> i32 {
    self.0.max_offset_secs
  }
  pub(crate) fn segment_at_utc(&self, utc_secs: i64) -> Option<OffsetSegment> {
    self.0.segment_at_utc(utc_secs)
  }
}
impl fmt::Debug for IanaZone {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("IanaZone").field(&self.0.name).finish()
  }
}
impl PartialEq for IanaZone {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0) || self.0.name == other.0.name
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
#[cfg(not(target_arch = "wasm32"))]
fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize, msg: &str) -> Result<&'a [u8], CronError> {
  let end = pos.checked_add(n).filter(|&e| e <= bytes.len()).ok_or_else(|| cron_err(msg.into()))?;
  let slice = &bytes[*pos..end];
  *pos = end;
  Ok(slice)
}
#[cfg(not(target_arch = "wasm32"))]
fn read_tzif_header(slice: &[u8]) -> Result<(u8, [usize; 6]), CronError> {
  ensure!(slice.len() >= 44 && &slice[0..4] == b"TZif", cron_err("malformed TZif header".into()));
  let ver = slice[4];
  ensure!(matches!(ver, b'2' | b'3'), cron_err("unsupported TZif version (expected v2 or v3)".into()));
  let counts = std::array::from_fn(|i| u32::from_be_bytes(slice[20 + i * 4..24 + i * 4].try_into().unwrap()) as usize);
  let [isut, isstd, _, _, typ, _] = counts;
  ensure!((1..=256).contains(&typ), cron_err("invalid TZif local time type count".into()));
  ensure!(isstd == 0 || isstd == typ, cron_err("invalid TZif isstd count".into()));
  ensure!(isut == 0 || isut == typ, cron_err("invalid TZif isut count".into()));
  Ok((ver, counts))
}
#[cfg(not(target_arch = "wasm32"))]
fn parse_tzif_bytes(name: &str, bytes: &[u8]) -> Result<TzifZone, CronError> {
  ensure!(bytes.len() <= MAX_TZIF_BYTES, cron_err(format!("TZif payload exceeds maximum of {MAX_TZIF_BYTES} bytes")));
  let (v1, [isut1, isstd1, leap1, time1, typ1, ch1]) = read_tzif_header(bytes)?;
  let v1_body = time1
    .checked_mul(5)
    .and_then(|n| n.checked_add(typ1.checked_mul(6)?))
    .and_then(|n| n.checked_add(ch1))
    .and_then(|n| n.checked_add(leap1.checked_mul(8)?))
    .and_then(|n| n.checked_add(isstd1))
    .and_then(|n| n.checked_add(isut1))
    .ok_or_else(|| cron_err("TZif v1 size overflow".into()))?;
  let mut pos = 44usize;
  let _ = take(bytes, &mut pos, v1_body, "truncated TZif v1 block")?;
  let (v2, [isut2, isstd2, leap2, time2, typ2, ch2]) = read_tzif_header(&bytes[pos..])?;
  ensure!(v2 == v1, cron_err("mismatched TZif v1/v2 header versions".into()));
  pos += 44;
  let trans_bytes = time2.checked_mul(8).ok_or_else(|| cron_err("TZif transition size overflow".into()))?;
  let mut transitions = Vec::with_capacity(time2);
  for &chunk in take(bytes, &mut pos, trans_bytes, "truncated TZif transitions")?.as_chunks::<8>().0 {
    let t = i64::from_be_bytes(chunk);
    ensure!(transitions.last().is_none_or(|&prev| prev < t), cron_err("non-monotonic TZif transition timestamps".into()));
    transitions.push(t);
  }
  let type_indices = take(bytes, &mut pos, time2, "truncated TZif type indices")?.to_vec();
  ensure!(type_indices.iter().all(|&i| usize::from(i) < typ2), cron_err("TZif transition type index out of bounds".into()));
  let (mut types, mut isdst_flags) = (Vec::with_capacity(typ2), Vec::with_capacity(typ2));
  for &chunk in take(bytes, &mut pos, typ2 * 6, "truncated TZif local time types")?.as_chunks::<6>().0 {
    let (utoff, isdst, desig) = (i32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]), chunk[4], chunk[5]);
    ensure!((-SECS_PER_DAY as i32..=SECS_PER_DAY as i32).contains(&utoff), cron_err(format!("TZif UTC offset {utoff}s out of range")));
    ensure!(isdst <= 1, cron_err("invalid TZif isdst flag".into()));
    ensure!(usize::from(desig) < ch2, cron_err("TZif designation index out of bounds".into()));
    types.push(utoff);
    isdst_flags.push(isdst);
  }
  let tail_skip = ch2.checked_add(leap2.checked_mul(12).ok_or_else(|| cron_err("TZif leap size overflow".into()))?).ok_or_else(|| cron_err("TZif tail overflow".into()))?;
  let _ = take(bytes, &mut pos, tail_skip, "truncated TZif designations or leap records")?;
  ensure!(take(bytes, &mut pos, isstd2, "truncated TZif isstd flags")?.iter().all(|&b| b <= 1), cron_err("invalid TZif isstd flag".into()));
  ensure!(take(bytes, &mut pos, isut2, "truncated TZif isut flags")?.iter().all(|&b| b <= 1), cron_err("invalid TZif isut flag".into()));
  let footer_slice = &bytes[pos..];
  ensure!(footer_slice.len() >= 2 && footer_slice[0] == b'\n' && footer_slice[footer_slice.len() - 1] == b'\n', cron_err("malformed TZif POSIX footer".into()));
  let inner = &footer_slice[1..footer_slice.len() - 1];
  ensure!(!inner.contains(&b'\n'), cron_err("unexpected newline inside TZif POSIX footer".into()));
  let footer = (!inner.is_empty()).then(|| std::str::from_utf8(inner).map_err(|_| cron_err("non-UTF-8 TZif POSIX footer".into())).and_then(parse_posix_tz)).transpose()?;
  let initial_offset = types[0];
  let std_offset_secs = footer.as_ref().map_or_else(
    || {
      type_indices
        .iter()
        .rev()
        .find_map(|&idx| (isdst_flags[usize::from(idx)] == 0).then(|| types[usize::from(idx)]))
        .or_else(|| isdst_flags.iter().position(|&d| d == 0).map(|i| types[i]))
        .unwrap_or(initial_offset)
    },
    CronTimeZone::std_offset_secs,
  );
  let mut max_offset_secs = types.iter().copied().fold(initial_offset, i32::max);
  if let Some(ref f) = footer {
    let f_max = match f {
      CronTimeZone::Utc => 0,
      CronTimeZone::FixedOffset(off) => *off,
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
const MAX_TZIF_SYMLINK_HOPS: usize = 8;
#[cfg(not(target_arch = "wasm32"))]
const MAX_TZIF_PENDING_COMPONENTS: usize = 64;

#[cfg(all(unix, target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64", target_arch = "riscv32", target_arch = "s390x", target_arch = "loongarch64")))]
const UNIX_O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(unix, target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
  unix,
  not(any(
    all(
      target_os = "linux",
      any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "s390x",
        target_arch = "loongarch64",
        target_arch = "aarch64",
        target_arch = "arm"
      )
    ),
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
  ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(all(unix, target_os = "linux"))]
const UNIX_ELOOP: i32 = 40;
#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
const UNIX_ELOOP: i32 = 62;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
const UNIX_ELOOP: i32 = 0;

#[cfg(not(target_arch = "wasm32"))]
enum TzifPathComp {
  Normal(std::ffi::OsString),
  ParentDir,
}

#[cfg(not(target_arch = "wasm32"))]
fn validate_tzif_rel_components(name: &str) -> Result<VecDeque<TzifPathComp>, CronError> {
  use std::path::{Component, Path};
  ensure!(
    !name.is_empty() && !name.contains('\0') && !name.starts_with('/') && !name.starts_with('\\') && !name.contains('\\'),
    cron_err(format!("timezone path escapes zoneinfo directory: '{name}'"))
  );
  let mut pending = VecDeque::new();
  for comp in Path::new(name).components() {
    match comp {
      Component::Normal(c) => pending.push_back(TzifPathComp::Normal(c.to_os_string())),
      Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir => {
        return Err(cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
      }
    }
  }
  ensure!(!pending.is_empty(), cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
  Ok(pending)
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_confined_tzif_path(canon_base: &std::path::Path, name: &str, mut pending: VecDeque<TzifPathComp>) -> Result<Option<(std::path::PathBuf, std::fs::Metadata)>, CronError> {
  use std::path::Component;
  let mut resolved: Vec<std::ffi::OsString> = Vec::new();
  let mut hops = 0usize;
  while let Some(step) = pending.pop_front() {
    let comp = match step {
      TzifPathComp::ParentDir => {
        ensure!(resolved.pop().is_some(), cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
        continue;
      }
      TzifPathComp::Normal(c) => c,
    };
    let mut candidate = canon_base.to_path_buf();
    for seg in &resolved {
      candidate.push(seg);
    }
    candidate.push(&comp);
    let Ok(meta) = std::fs::symlink_metadata(&candidate) else { return Ok(None) };
    if meta.file_type().is_symlink() {
      hops += 1;
      ensure!(hops <= MAX_TZIF_SYMLINK_HOPS, cron_err(format!("timezone symlink loop or too many symlink hops: '{name}'")));
      let Ok(target) = std::fs::read_link(&candidate) else { return Ok(None) };
      ensure!(!target.is_absolute(), cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
      let mut link_comps = Vec::new();
      for c in target.components() {
        match c {
          Component::Prefix(_) | Component::RootDir => {
            return Err(cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
          }
          Component::CurDir => {}
          Component::ParentDir => link_comps.push(TzifPathComp::ParentDir),
          Component::Normal(seg) => link_comps.push(TzifPathComp::Normal(seg.to_os_string())),
        }
      }
      ensure!(pending.len().saturating_add(link_comps.len()) <= MAX_TZIF_PENDING_COMPONENTS, cron_err(format!("timezone symlink path too deep: '{name}'")));
      for c in link_comps.into_iter().rev() {
        pending.push_front(c);
      }
      continue;
    }
    if !pending.is_empty() {
      ret_if!(!meta.is_dir(), Ok(None));
      resolved.push(comp);
      continue;
    }
    ret_if!(!meta.is_file(), Ok(None));
    return Ok(Some((candidate, meta)));
  }
  Ok(None)
}

#[cfg(not(target_arch = "wasm32"))]
fn open_confined_tzif_file(canon_base: &std::path::Path, final_path: &std::path::Path, expected_meta: &std::fs::Metadata, name: &str) -> Result<Option<(std::fs::File, std::fs::Metadata)>, CronError> {
  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(UNIX_O_NOFOLLOW);
  }
  let file = match opts.open(final_path) {
    Ok(f) => f,
    Err(e) => {
      #[cfg(unix)]
      {
        let is_eloop = UNIX_ELOOP != 0 && e.raw_os_error() == Some(UNIX_ELOOP);
        if is_eloop || std::fs::symlink_metadata(final_path).is_ok_and(|m| m.file_type().is_symlink()) {
          return Err(cron_err(format!("timezone path changed during open: '{name}'")));
        }
      }
      #[cfg(not(unix))]
      let _ = e;
      return Ok(None);
    }
  };
  let Ok(meta) = file.metadata() else { return Ok(None) };
  ret_if!(!meta.is_file(), Ok(None));
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    ensure!(meta.dev() == expected_meta.dev() && meta.ino() == expected_meta.ino(), cron_err(format!("timezone file changed during open: '{name}'")));
    let Ok(post_canon) = std::fs::canonicalize(final_path) else {
      return Err(cron_err(format!("timezone file changed during open: '{name}'")));
    };
    ensure!(post_canon.starts_with(canon_base), cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
    let Ok(post_meta) = std::fs::symlink_metadata(&post_canon) else {
      return Err(cron_err(format!("timezone file changed during open: '{name}'")));
    };
    ensure!(post_meta.dev() == meta.dev() && post_meta.ino() == meta.ino(), cron_err(format!("timezone file changed during open: '{name}'")));
  }
  #[cfg(not(unix))]
  {
    let _ = expected_meta;
    let Ok(post_canon) = std::fs::canonicalize(final_path) else {
      return Err(cron_err(format!("timezone file changed during open: '{name}'")));
    };
    ensure!(post_canon.starts_with(canon_base), cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
  }
  Ok(Some((file, meta)))
}

#[cfg(not(target_arch = "wasm32"))]
fn load_tzif_from_disk(name: &str) -> Result<Option<TzifZone>, CronError> {
  use std::{io::Read, path::PathBuf};
  let pending = validate_tzif_rel_components(name)?;
  let base = std::env::var_os("TZDIR").filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/usr/share/zoneinfo"));
  let Ok(canon_base) = std::fs::canonicalize(&base) else { return Ok(None) };
  let Some((final_path, expected_meta)) = resolve_confined_tzif_path(&canon_base, name, pending)? else { return Ok(None) };
  let Some((file, meta)) = open_confined_tzif_file(&canon_base, &final_path, &expected_meta, name)? else { return Ok(None) };
  ensure!(meta.len() <= MAX_TZIF_BYTES as u64, cron_err(format!("timezone file '{name}' exceeds maximum of {MAX_TZIF_BYTES} bytes")));
  let mut buf = Vec::with_capacity(meta.len() as usize);
  ret_if!(file.take(MAX_TZIF_BYTES as u64 + 1).read_to_end(&mut buf).is_err(), Ok(None));
  ensure!(buf.len() <= MAX_TZIF_BYTES, cron_err(format!("timezone file '{name}' exceeds maximum of {MAX_TZIF_BYTES} bytes")));
  parse_tzif_bytes(name, &buf).map(Some)
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct TzifCache {
  positive: cordis_core::FastMap<Box<str>, Arc<TzifZone>>,
  positive_order: VecDeque<Box<str>>,
  negative: cordis_core::FastMap<Box<str>, ()>,
  negative_order: VecDeque<Box<str>>,
}
#[cfg(not(target_arch = "wasm32"))]
static TZIF_CACHE: std::sync::LazyLock<std::sync::Mutex<TzifCache>> = std::sync::LazyLock::new(|| std::sync::Mutex::new(TzifCache::default()));
#[cfg(not(target_arch = "wasm32"))]
fn lookup_cached_iana(name: &str) -> Option<Option<CronTimeZone>> {
  let cache = cordis_core::lock::lock(&TZIF_CACHE);
  if let Some(tz) = cache.positive.get(name) {
    return Some(Some(CronTimeZone::Iana(IanaZone(Arc::clone(tz)))));
  }
  cache.negative.contains_key(name).then_some(None)
}
#[cfg(not(target_arch = "wasm32"))]
fn insert_cached_iana(name: &str, val: Option<Arc<TzifZone>>) {
  let mut cache = cordis_core::lock::lock(&TZIF_CACHE);
  match val {
    Some(tz) => {
      if !cache.positive.contains_key(name) {
        while cache.positive.len() >= MAX_CACHED_TZIF_ZONES {
          let Some(old) = cache.positive_order.pop_front() else { break };
          cache.positive.remove(&old);
        }
        cache.positive_order.push_back(Box::from(name));
        cache.positive.insert(Box::from(name), tz);
      }
    }
    None => {
      if !cache.positive.contains_key(name) && !cache.negative.contains_key(name) {
        while cache.negative.len() >= MAX_NEGATIVE_TZIF_ZONES {
          let Some(old) = cache.negative_order.pop_front() else { break };
          cache.negative.remove(&old);
        }
        cache.negative_order.push_back(Box::from(name));
        cache.negative.insert(Box::from(name), ());
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
fn load_cached_iana(name: &str) -> Result<Option<CronTimeZone>, CronError> {
  if let Some(cached) = lookup_cached_iana(name) {
    return Ok(cached);
  }
  let parsed = load_tzif_from_disk(name)?.map(Arc::new);
  insert_cached_iana(name, parsed.clone());
  Ok(parsed.map(|tz| CronTimeZone::Iana(IanaZone(tz))))
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
      WireTimeZone::Iana(name) => Self::resolve_iana(&name, true).map_err(serde::de::Error::custom),
    }
  }
}
impl CronTimeZone {
  fn resolve_iana(name: &str, load_disk: bool) -> Result<Self, CronError> {
    ret_if!(matches!(name, "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z"), Ok(Self::Utc));
    ensure!(validate_iana_name(name), cron_err(format!("invalid IANA timezone name '{name}'")));
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(tz) = if load_disk { load_cached_iana(name)? } else { lookup_cached_iana(name).flatten() } {
      return Ok(tz);
    }
    #[cfg(target_arch = "wasm32")]
    let _ = load_disk;
    lookup_iana_zone(name).ok_or_else(|| cron_err(format!("unknown timezone '{name}'")))
  }
  pub fn parse(tz: &str) -> Result<Self, CronError> {
    ensure!(!tz.is_empty(), cron_err("timezone string is empty".into()));
    ensure!(tz.len() <= MAX_TIMEZONE_BYTES, cron_err(format!("timezone length {} exceeds maximum of {MAX_TIMEZONE_BYTES} bytes", tz.len())));
    ensure!(!tz.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()), cron_err(format!("invalid whitespace or control character in timezone '{tz}'")));
    ret_if!(matches!(tz, "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z"), Ok(Self::Utc));
    if validate_iana_name(tz) {
      return Self::resolve_iana(tz, true);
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
  pub(crate) fn segment_at_utc(&self, utc_secs: i64) -> Option<OffsetSegment> {
    match self {
      Self::Utc | Self::FixedOffset(_) => None,
      Self::Dst(rule) => rule.segment_at_utc(utc_secs),
      Self::Iana(tz) => tz.segment_at_utc(utc_secs),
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
