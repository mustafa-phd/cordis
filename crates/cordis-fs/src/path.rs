use crate::error::{FsError, FsResult, ensure, inv_path};
pub use cordis_core::FastBuildHasher;
use cordis_integrity::HEX_LOWER;
use std::{
  collections::hash_map::RandomState,
  hash::{BuildHasher, Hasher},
  path::{Component, Path, PathBuf},
  sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
  },
};
use url::Url;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

macro_rules! impl_from {
  ($target:ty => $( $from:ty : |$v:ident| $body:expr ),+ $(,)?) => {
    $( impl From<$from> for $target { fn from($v: $from) -> Self { $body } } )+
  };
}
pub(crate) use impl_from;

pub(crate) fn ensure_trailing_slash(url: &mut Url) {
  if !url.path().ends_with('/') && url.path_segments_mut().map(|mut s| _ = s.push("")).is_err() {
    url.set_path(&format!("{}/", url.path()));
  }
}
static TEMP_SEED: LazyLock<u64> = LazyLock::new(|| {
  let mut h = RandomState::new().build_hasher();
  h.write_u64(0x9e3779b97f4a7c15);
  h.finish()
});
fn next_temp_u64() -> u64 {
  let mut z = TEMP_SEED.wrapping_add(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
  z ^ (z >> 31)
}
pub(crate) fn next_temp_hex(rand_bytes: usize) -> String {
  let mut out = String::with_capacity(rand_bytes * 2);
  let mut rem = rand_bytes;
  while rem > 0 {
    let mut v = next_temp_u64();
    let take = rem.min(8);
    for _ in 0..take {
      out.push(HEX_LOWER[((v >> 4) & 0xf) as usize] as char);
      out.push(HEX_LOWER[(v & 0xf) as usize] as char);
      v >>= 8;
    }
    rem -= take;
  }
  out
}
pub(crate) fn next_temp_name(avoid_leaf: &str) -> String {
  let avoid = avoid_leaf.trim_end_matches(['.', ' ']);
  let (mut id, mut buf) = (next_temp_u64() & ((1u64 << 48) - 1), *b".cordis-000000000000.tmp");
  loop {
    let mut v = id;
    for slot in buf[8..20].iter_mut().rev() {
      (*slot, v) = (HEX_LOWER[(v & 0xf) as usize], v >> 4);
    }
    if let Ok(name) = std::str::from_utf8(&buf)
      && (avoid.len() != 24 || !name.eq_ignore_ascii_case(avoid))
    {
      return name.to_owned();
    }
    id = (id + 1) & ((1u64 << 48) - 1);
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathInput {
  Url(Url),
  Path(String),
  Segments(Vec<String>),
  InvalidOsPath(PathBuf),
}
fn path_input_from_os(p: &Path) -> PathInput {
  match p.to_str() {
    Some(s) => PathInput::Path(s.to_owned()),
    None => PathInput::InvalidOsPath(p.to_path_buf()),
  }
}
impl_from!(PathInput =>
  Url: |u| Self::Url(u),
  &Url: |u| Self::Url(u.clone()),
  String: |p| Self::Path(p),
  &str: |p| Self::Path(p.to_owned()),
  &Path: |p| path_input_from_os(p),
  PathBuf: |p| match p.into_os_string().into_string() { Ok(s) => Self::Path(s), Err(os) => Self::InvalidOsPath(PathBuf::from(os)) },
  &PathBuf: |p| path_input_from_os(p),
  Vec<String>: |s| Self::Segments(s),
  &[&str]: |s| Self::Segments(s.iter().map(|v| (*v).to_owned()).collect()),
);
impl<const N: usize> From<[&str; N]> for PathInput {
  fn from(s: [&str; N]) -> Self {
    Self::Segments(s.into_iter().map(str::to_owned).collect())
  }
}
#[inline]
pub fn is_url(p: &str) -> bool {
  let b = p.as_bytes();
  if b.len() < 3 || !b[0].is_ascii_alphabetic() {
    return false;
  }
  for (i, &c) in b.iter().enumerate().skip(1) {
    if c == b':' {
      return i >= 2;
    }
    if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')) {
      return false;
    }
  }
  false
}
pub fn is_scheme_only(s: &str) -> bool {
  s.strip_suffix(':').map(str::as_bytes).is_some_and(|b| !b.is_empty() && b[0].is_ascii_alphabetic() && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')))
}
pub fn is_hierarchical(url: &Url) -> bool {
  !url.cannot_be_a_base()
}
pub fn percent_decode_segment(seg: &str, url: &Url) -> FsResult<String> {
  decode_percent_strict(seg).ok_or_else(|| inv_path(url, format!("invalid percent-encoding in {url}")))
}
fn is_root_path(url: &Url) -> bool {
  let (p, b) = (url.path(), url.path().as_bytes());
  p.is_empty() || p == "/" || (url.scheme() == "file" && b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' && (b.len() == 3 || (b.len() == 4 && b[3] == b'/')))
}
pub(crate) fn is_trailing_dir(url: &Url) -> bool {
  is_hierarchical(url) && !is_root_path(url) && url.path().ends_with('/')
}
pub fn strip_trailing_slash(url: &Url) -> Url {
  let mut u = url.clone();
  if is_trailing_dir(url) {
    u.set_path(url.path().trim_end_matches('/'));
  }
  u
}
pub(crate) fn split_parent_leaf(url: &Url) -> Option<(Url, String, bool)> {
  (is_hierarchical(url) && !is_root_path(url)).then_some(())?;
  let (path, tr) = (url.path(), url.path().ends_with('/'));
  let trimmed = path.strip_suffix('/').unwrap_or(path);
  let slash = trimmed.rfind('/')?;
  let leaf = &trimmed[slash + 1..];
  (!leaf.is_empty()).then(|| {
    let mut parent = url.clone();
    parent.set_path(&trimmed[..=slash]);
    (parent, leaf.to_owned(), tr)
  })
}
pub(crate) fn append_encoded_segments(base: &Url, segs: &[String], trailing: bool) -> Url {
  let base_path = base.path().trim_end_matches('/');
  let extra: usize = segs.iter().map(|s| 1 + s.len()).sum();
  let mut p = String::with_capacity(base_path.len() + extra + 1);
  p.push_str(base_path);
  for s in segs {
    p.push('/');
    p.push_str(s);
  }
  if (trailing && !p.ends_with('/')) || p.is_empty() {
    p.push('/');
  }
  let mut out = base.clone();
  out.set_path(&p);
  out
}
#[inline]
pub(crate) fn needs_name_encode(b: u8) -> bool {
  b <= 0x20 || matches!(b, b'%' | b'?' | b'#' | b'\\') || b >= 0x80
}
#[inline]
pub(crate) fn is_windows_drive_pipe(b: &[u8]) -> bool {
  b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'|'
}
#[inline]
fn try_extend_segments(base: &Url, f: impl FnOnce(&mut url::PathSegmentsMut<'_>)) -> Option<Url> {
  let mut out = base.clone();
  out.path_segments_mut().ok().map(|mut segs| f(segs.pop_if_empty()))?;
  Some(out)
}
pub(crate) fn push_encoded_path(out: &mut String, s: &str) {
  let bytes = s.as_bytes();
  let mut start = 0;
  for (i, &b) in bytes.iter().enumerate() {
    if needs_name_encode(b) {
      if start < i {
        out.push_str(&s[start..i]);
      }
      out.push('%');
      out.push(HEX_UPPER[(b >> 4) as usize] as char);
      out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
      start = i + 1;
    }
  }
  if start < bytes.len() {
    out.push_str(&s[start..]);
  }
}
#[inline]
fn check_segment(seg: &str, is_file_first: bool) -> Result<bool, ()> {
  let b = seg.as_bytes();
  if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
    return Err(());
  }
  Ok(!(is_file_first && is_windows_drive_pipe(b)) && b.iter().all(|&c| !needs_name_encode(c)))
}
pub(crate) fn normalize_prefix(prefix: &str, check_hier: bool, kind: &str) -> FsResult<String> {
  if prefix.is_empty() || is_scheme_only(prefix) {
    return Ok(prefix.to_ascii_lowercase());
  }
  let url = Url::parse(prefix).map_err(|e| FsError::invalid_path(None, format!("invalid {kind} prefix {prefix:?}")).with_cause(e))?;
  assert_location(&url)?;
  let h = url.as_str();
  Ok(if (!check_hier || is_hierarchical(&url)) && !h.ends_with('/') { format!("{h}/") } else { h.to_owned() })
}
pub(crate) fn path_prefix_match(pre: &str, path: &str) -> bool {
  pre.is_empty() || path == pre || (path.len() > pre.len() && path.starts_with(pre) && path.as_bytes()[pre.len()] == b'/')
}
#[inline]
pub fn decode_percent_strict(input: &str) -> Option<String> {
  cordis_integrity::http::decode_percent_strict(input).ok()
}
fn write_segments<'a>(names: impl IntoIterator<Item = &'a str>, base: &Url, out: &mut String) -> bool {
  let (mut count, mut last_was_dotdot) = (0usize, false);
  for n in names.into_iter().filter(|&n| !n.is_empty() && n != ".") {
    if count > 0 {
      out.push('/');
    }
    let b = n.as_bytes();
    if base.scheme() == "file" && is_windows_drive_pipe(b) && (count == 0 || last_was_dotdot) && base.join(&format!("{out}{n}")).is_ok_and(|u| u.path().as_bytes() == [b'/', b[0], b':']) {
      out.push(b[0] as char);
      out.push_str("%7C");
      (last_was_dotdot, count) = (false, count + 1);
      continue;
    }
    push_encoded_path(out, n);
    (last_was_dotdot, count) = (n == "..", count + 1);
  }
  count > 0
}
#[inline]
fn is_simple_rel_path(s: &str, base: &Url) -> bool {
  let b = s.as_bytes();
  if b.is_empty() || matches!(b[0], b'/' | b'\\') || base.query().is_some() || base.fragment().is_some() {
    return false;
  }
  let (is_file, mut seg_start, mut prev_slash) = (base.scheme() == "file", 0usize, false);
  for (i, &c) in b.iter().enumerate() {
    if c == b'/' {
      let seg = &b[seg_start..i];
      if prev_slash || seg == b"." || seg == b".." || (is_file && seg_start == 0 && is_windows_drive_pipe(seg)) {
        return false;
      }
      (seg_start, prev_slash) = (i + 1, true);
    } else if c <= 0x20 || matches!(c, b'\\' | b'%' | b'?' | b'#' | b':') || c >= 0x80 {
      return false;
    } else {
      prev_slash = false;
    }
  }
  let tail = &b[seg_start..];
  !(tail == b"." || tail == b".." || (is_file && seg_start == 0 && is_windows_drive_pipe(tail)))
}
pub fn resolve_path(path: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
  let (input, bad) = (path.into(), |m: &str, inp: &PathInput| FsError::invalid_path(None, format!("{m}: {inp:?}")));
  match input {
    PathInput::InvalidOsPath(p) => Err(FsError::invalid_path(None, format!("non-UTF-8 OS path: {p:?}"))),
    PathInput::Url(u) => Ok(u),
    PathInput::Path(ref s) if is_url(s) => Url::parse(s).map_err(|e| FsError::invalid_path(None, format!("invalid URL {s:?}")).with_cause(e)),
    input => {
      let base = base.ok_or_else(|| bad("missing base URL", &input))?;
      ensure(is_hierarchical(base), || inv_path(base, format!("non-hierarchical {base}")))?;
      if let PathInput::Path(s) = &input
        && is_simple_rel_path(s, base)
        && let Some(out) = try_extend_segments(base, |segs| _ = segs.extend(s.split('/')))
      {
        return Ok(out);
      }
      if let PathInput::Segments(ns) = &input {
        let mut all_simple = !ns.is_empty() && base.query().is_none() && base.fragment().is_none();
        let is_file = base.scheme() == "file";
        for (idx, seg) in ns.iter().enumerate() {
          all_simple &= check_segment(seg, idx == 0 && is_file).map_err(|()| bad("invalid segment", &input))?;
        }
        if all_simple && let Some(out) = try_extend_segments(base, |segs| _ = segs.extend(ns.iter().map(String::as_str))) {
          return Ok(out);
        }
      }
      let mut dir = base.clone();
      dir.set_query(None);
      dir.set_fragment(None);
      ensure_trailing_slash(&mut dir);
      let mut reference = String::new();
      match &input {
        PathInput::Path(s) => {
          let (mut p, b) = (s.as_str(), s.as_bytes());
          reference.reserve(s.len() + 4);
          if b.len() >= 3 && matches!(b[0], b'/' | b'\\') && matches!(b[1], b'/' | b'\\') && !matches!(b[2], b'/' | b'\\') {
            let (rest, end) = (&p[2..], p[2..].find(['/', '\\']).unwrap_or(p.len() - 2));
            p = &rest[end..];
            reference.push_str("//");
            reference.push_str(&rest[..end]);
            reference.push('/');
          } else if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\') {
            reference.push_str(if dir.scheme() == "file" { "///" } else { "/" });
          } else {
            reference.push_str(if p.starts_with(['/', '\\']) { "/" } else { "./" });
          }
          let mut last = "";
          let has_segs = write_segments(p.split(['/', '\\']).inspect(|seg| last = seg), &dir, &mut reference);
          if has_segs && matches!(last, "" | "." | "..") {
            reference.push('/');
          }
        }
        PathInput::Segments(ns) => {
          reference.reserve(2 + ns.iter().map(|s| s.len() + 1).sum::<usize>());
          reference.push_str("./");
          write_segments(ns.iter().map(String::as_str), &dir, &mut reference);
        }
        PathInput::Url(_) | PathInput::InvalidOsPath(_) => unreachable!(),
      }
      dir.join(&reference).map_err(|e| bad("join failed", &input).with_cause(e))
    }
  }
}
#[cold]
#[inline(never)]
fn err_loc(url: &Url, kind: &str, href: &str) -> FsError {
  inv_path(url, format!("{kind} disallowed: {href}"))
}
#[cold]
#[inline(never)]
fn assert_location_percent(path: &str, hierarchical: bool, url: &Url, href: &str) -> FsResult<()> {
  for seg in path.split('/') {
    ensure(!matches!(seg, "." | ".."), || err_loc(url, "dot segment", href))?;
    if seg.as_bytes().contains(&b'%') {
      let mut buf = [0u8; 256];
      let owned;
      let dec = if seg.len() <= 256 {
        let len = cordis_integrity::http::decode_percent_strict_into(seg, &mut buf).map_err(|_| inv_path(url, format!("invalid percent-encoding in {url}")))?;
        &buf[..len]
      } else {
        owned = decode_percent_strict(seg).ok_or_else(|| inv_path(url, format!("invalid percent-encoding in {url}")))?;
        owned.as_bytes()
      };
      ensure(!(hierarchical && dec.contains(&b'/')), || err_loc(url, "encoded '/'", href))?;
      ensure(dec != b"." && dec != b"..", || err_loc(url, "encoded dot segment", href))?;
    }
  }
  Ok(())
}
pub fn assert_location(url: &Url) -> FsResult<()> {
  let href = url.as_str();
  let path = url.path();
  let bytes = path.as_bytes();
  let hierarchical = bytes.first() == Some(&b'/') || href.as_bytes().get(url.scheme().len()..url.scheme().len() + 3) == Some(b"://");
  if hierarchical && (url.query().is_some() || url.fragment().is_some() || matches!(href.as_bytes().last(), Some(b'?' | b'#'))) {
    return Err(err_loc(url, "query/fragment", href));
  }
  let (chunks, _) = bytes.as_chunks::<8>();
  let mut i = 0usize;
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let hit = cordis_integrity::ascii::has_byte_swar_mask(w, b'%') | cordis_integrity::ascii::has_byte_swar_mask(w, b'.');
    if hit != 0 {
      i += (hit.trailing_zeros() >> 3) as usize;
      break;
    }
    i += 8;
  }
  while i < bytes.len() {
    match bytes[i] {
      b'%' => return assert_location_percent(path, hierarchical, url, href),
      b'.' if i == 0 || bytes[i - 1] == b'/' => {
        let next = bytes.get(i + 1).copied();
        if next.is_none() || next == Some(b'/') || (next == Some(b'.') && matches!(bytes.get(i + 2).copied(), None | Some(b'/'))) {
          return Err(err_loc(url, "dot segment", href));
        }
      }
      _ => {}
    }
    i += 1;
  }
  Ok(())
}
pub fn is_temporary_file(name: &str) -> bool {
  let b = name.as_bytes();
  b.len() == 24 && b[..8].eq_ignore_ascii_case(b".cordis-") && b[20..].eq_ignore_ascii_case(b".tmp") && b[8..20].iter().all(u8::is_ascii_hexdigit)
}

pub fn normalize_lexical_path(path: &Path) -> PathBuf {
  let mut out = PathBuf::new();
  for c in path.components() {
    match c {
      Component::CurDir => {}
      Component::ParentDir => {
        if matches!(out.components().next_back(), Some(Component::Normal(_))) {
          out.pop();
        } else if !out.has_root() {
          out.push(c);
        }
      }
      _ => out.push(c),
    }
  }
  if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}
