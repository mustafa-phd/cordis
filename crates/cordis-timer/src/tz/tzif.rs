#[cfg(not(target_arch = "wasm32"))]
use super::parse_posix_tz;
use super::{CronTimeZone, OffsetSegment};
use crate::cron::MAX_TIMEZONE_BYTES;
#[cfg(not(target_arch = "wasm32"))]
use crate::cron::{CronError, SECS_PER_DAY, cron_err};
#[cfg(not(target_arch = "wasm32"))]
use std::collections::VecDeque;
use std::{fmt, sync::Arc};

#[cfg(not(target_arch = "wasm32"))]
const MAX_TZIF_BYTES: usize = 65_536;
#[cfg(not(target_arch = "wasm32"))]
const MAX_CACHED_TZIF_ZONES: usize = 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_NEGATIVE_TZIF_ZONES: usize = 1024;
pub(super) struct TzifZone {
  name: Box<str>,
  transitions: Box<[i64]>,
  type_indices: Box<[u8]>,
  types: Box<[i32]>,
  initial_offset: i32,
  footer: Option<CronTimeZone>,
  pub(super) std_offset_secs: i32,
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
  pub(super) fn offset_at_utc(&self, utc_secs: i64) -> i32 {
    let n = self.transitions.len();
    if n == 0 {
      return match &self.footer {
        Some(CronTimeZone::Dst(rule)) => rule.offset_at_utc(utc_secs),
        _ => self.footer_fixed_offset(self.initial_offset),
      };
    }
    if utc_secs < self.transitions[0] {
      return self.initial_offset;
    }
    let last_t = self.transitions[n - 1];
    if utc_secs >= last_t {
      return match &self.footer {
        Some(CronTimeZone::Dst(rule)) => {
          if utc_secs.saturating_sub(last_t) > 800 * 86_400 {
            rule.offset_at_utc(utc_secs)
          } else {
            self.segment_at_utc(utc_secs).map_or(self.std_offset_secs, |seg| seg.offset_secs)
          }
        }
        _ => self.footer_fixed_offset(self.offset_at_index(n - 1)),
      };
    }
    let idx = self.transitions.partition_point(|&t| t <= utc_secs) - 1;
    self.offset_at_index(idx)
  }
  fn segment_at_utc(&self, utc_secs: i64) -> Option<OffsetSegment> {
    const MIN_BOUND: i64 = i64::MIN / 2;
    const MAX_BOUND: i64 = i64::MAX / 2;
    let n = self.transitions.len();
    if n == 0 {
      return match &self.footer {
        Some(CronTimeZone::Dst(rule)) => rule.segment_at_utc(utc_secs),
        _ => {
          let off = self.footer_fixed_offset(self.initial_offset);
          Some(OffsetSegment::new(MIN_BOUND, MAX_BOUND, off, off, off))
        }
      };
    }
    if utc_secs < self.transitions[0] {
      let off = self.initial_offset;
      return Some(OffsetSegment::new(MIN_BOUND, self.transitions[0], off, off, self.offset_at_index(0)));
    }
    let last_t = self.transitions[n - 1];
    if utc_secs >= last_t {
      let last_off = self.offset_at_index(n - 1);
      let prev_off = if n >= 2 { self.offset_at_index(n - 2) } else { self.initial_offset };
      return match &self.footer {
        Some(CronTimeZone::Dst(rule)) => {
          let mut seg = rule.segment_at_utc(utc_secs)?;
          if seg.start_utc < last_t {
            seg.start_utc = last_t;
            seg.offset_secs = last_off;
            seg.prev_offset_secs = prev_off;
          }
          Some(seg)
        }
        _ => {
          let off = self.footer_fixed_offset(last_off);
          Some(OffsetSegment::new(last_t, MAX_BOUND, off, prev_off, off))
        }
      };
    }
    let idx = self.transitions.partition_point(|&t| t <= utc_secs) - 1;
    let off = self.offset_at_index(idx);
    let prev_off = if idx == 0 { self.initial_offset } else { self.offset_at_index(idx - 1) };
    let next_off = self.offset_at_index(idx + 1);
    Some(OffsetSegment::new(self.transitions[idx], self.transitions[idx + 1], off, prev_off, next_off))
  }
}
#[derive(Clone)]
pub struct IanaZone(pub(super) Arc<TzifZone>);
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
pub(super) fn validate_iana_name(name: &str) -> bool {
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
  let counts = std::array::from_fn(|i| {
    let o = 20 + i * 4;
    u32::from_be_bytes([slice[o], slice[o + 1], slice[o + 2], slice[o + 3]]) as usize
  });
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
  let trans_slice = take(bytes, &mut pos, trans_bytes, "truncated TZif transitions")?;
  let mut transitions = Vec::with_capacity(time2);
  for &chunk in trans_slice.as_chunks::<8>().0 {
    let t = i64::from_be_bytes(chunk);
    ensure!(transitions.last().is_none_or(|&prev| prev < t), cron_err("non-monotonic TZif transition timestamps".into()));
    transitions.push(t);
  }
  let type_indices = take(bytes, &mut pos, time2, "truncated TZif type indices")?.to_vec();
  ensure!(type_indices.iter().all(|&i| usize::from(i) < typ2), cron_err("TZif transition type index out of bounds".into()));
  let types_slice = take(bytes, &mut pos, typ2 * 6, "truncated TZif local time types")?;
  let (mut types, mut isdst_flags) = (Vec::with_capacity(typ2), Vec::with_capacity(typ2));
  for &chunk in types_slice.as_chunks::<6>().0 {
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
fn resolve_confined_tzif_path(canon_base: &std::path::Path, name: &str, mut pending: VecDeque<Option<std::ffi::OsString>>) -> Result<Option<(std::path::PathBuf, std::fs::Metadata)>, CronError> {
  use std::path::Component;
  let esc = || cron_err(format!("timezone path escapes zoneinfo directory: '{name}'"));
  let (mut resolved, mut hops) = (Vec::<std::ffi::OsString>::new(), 0usize);
  while let Some(step) = pending.pop_front() {
    let Some(comp) = step else {
      ensure!(resolved.pop().is_some(), esc());
      continue;
    };
    let mut candidate = canon_base.to_path_buf();
    resolved.iter().for_each(|seg| candidate.push(seg));
    candidate.push(&comp);
    let Ok(meta) = std::fs::symlink_metadata(&candidate) else { return Ok(None) };
    if meta.file_type().is_symlink() {
      hops += 1;
      ensure!(hops <= MAX_TZIF_SYMLINK_HOPS, cron_err(format!("timezone symlink loop or too many symlink hops: '{name}'")));
      let Ok(target) = std::fs::read_link(&candidate) else { return Ok(None) };
      ensure!(!target.is_absolute(), esc());
      let mut link_comps = Vec::new();
      for c in target.components() {
        match c {
          Component::Prefix(_) | Component::RootDir => return Err(esc()),
          Component::CurDir => {}
          Component::ParentDir => link_comps.push(None),
          Component::Normal(seg) => link_comps.push(Some(seg.to_os_string())),
        }
      }
      ensure!(pending.len().saturating_add(link_comps.len()) <= MAX_TZIF_PENDING_COMPONENTS, cron_err(format!("timezone symlink path too deep: '{name}'")));
      link_comps.into_iter().rev().for_each(|c| pending.push_front(c));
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
  }
  #[cfg(not(unix))]
  let _ = expected_meta;
  let Ok(post_canon) = std::fs::canonicalize(final_path) else {
    return Err(cron_err(format!("timezone file changed during open: '{name}'")));
  };
  ensure!(post_canon.starts_with(canon_base), cron_err(format!("timezone path escapes zoneinfo directory: '{name}'")));
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    let Ok(post_meta) = std::fs::symlink_metadata(&post_canon) else {
      return Err(cron_err(format!("timezone file changed during open: '{name}'")));
    };
    ensure!(post_meta.dev() == meta.dev() && post_meta.ino() == meta.ino(), cron_err(format!("timezone file changed during open: '{name}'")));
  }
  Ok(Some((file, meta)))
}

#[cfg(not(target_arch = "wasm32"))]
fn load_tzif_from_disk(name: &str) -> Result<Option<TzifZone>, CronError> {
  use std::{
    io::Read,
    path::{Component, Path, PathBuf},
  };
  let esc = || cron_err(format!("timezone path escapes zoneinfo directory: '{name}'"));
  ensure!(!name.is_empty() && !name.contains(['\0', '\\']) && !name.starts_with('/'), esc());
  let pending: VecDeque<Option<std::ffi::OsString>> = Path::new(name)
    .components()
    .map(|c| match c {
      Component::Normal(s) => Ok(Some(s.to_os_string())),
      _ => Err(esc()),
    })
    .collect::<Result<_, _>>()?;
  ensure!(!pending.is_empty(), esc());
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
fn push_bounded_cache<V>(map: &mut cordis_core::FastMap<Box<str>, V>, order: &mut VecDeque<Box<str>>, cap: usize, name: &str, val: V) {
  while map.len() >= cap {
    let Some(old) = order.pop_front() else { break };
    map.remove(&old);
  }
  order.push_back(Box::from(name));
  map.insert(Box::from(name), val);
}
#[cfg(not(target_arch = "wasm32"))]
fn insert_cached_iana(name: &str, val: Option<Arc<TzifZone>>) {
  let mut guard = cordis_core::lock::lock(&TZIF_CACHE);
  let cache = &mut *guard;
  match val {
    Some(tz) if !cache.positive.contains_key(name) => push_bounded_cache(&mut cache.positive, &mut cache.positive_order, MAX_CACHED_TZIF_ZONES, name, tz),
    None if !cache.positive.contains_key(name) && !cache.negative.contains_key(name) => push_bounded_cache(&mut cache.negative, &mut cache.negative_order, MAX_NEGATIVE_TZIF_ZONES, name, ()),
    _ => {}
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn load_cached_iana(name: &str) -> Result<Option<CronTimeZone>, CronError> {
  if let Some(cached) = lookup_cached_iana(name) {
    return Ok(cached);
  }
  let parsed = load_tzif_from_disk(name)?.map(Arc::new);
  insert_cached_iana(name, parsed.clone());
  Ok(parsed.map(|tz| CronTimeZone::Iana(IanaZone(tz))))
}
