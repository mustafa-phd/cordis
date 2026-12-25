use crate::error::{FsError, FsResult, ensure, inv_path, not_sup};
pub use cordis_core::FastBuildHasher;
use cordis_integrity::codec::hex_nibble;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use std::{
  collections::hash_map::RandomState,
  hash::{BuildHasher, Hasher},
  path::{Path, PathBuf},
  sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
  },
};
use url::Url;

pub(crate) type FastHashMap<K, V> = cordis_core::FastMap<K, V>;
pub(crate) type FastHashSet<T> = cordis_core::FastSet<T>;

pub(crate) const ATOMIC_TEMP_ATTEMPTS: usize = 16;
pub(crate) const ATOMIC_RENAME_RETRIES: usize = 10;
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
pub(crate) const MAX_LINKS: usize = 40;
const NAME_ENCODE_SET: &AsciiSet = &CONTROLS.remove(0x7F).add(b' ').add(b'%').add(b'?').add(b'#').add(b'\\');
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

macro_rules! impl_from {
  ($target:ty => $( $from:ty : |$v:ident| $body:expr ),+ $(,)?) => {
    $( impl From<$from> for $target { fn from($v: $from) -> Self { $body } } )+
  };
}
pub(crate) use impl_from;

pub(crate) fn is_dir_url(u: &Url) -> bool {
  is_hierarchical(u) && u.path().ends_with('/')
}
pub(crate) fn ensure_trailing_slash(url: &mut Url) {
  let path = url.path();
  if !path.ends_with('/') {
    let pb = path.as_bytes();
    if pb.len() < 512 {
      let mut buf = [0u8; 512];
      buf[..pb.len()].copy_from_slice(pb);
      buf[pb.len()] = b'/';
      if let Ok(p) = std::str::from_utf8(&buf[..pb.len() + 1]) {
        url.set_path(p);
        return;
      }
    }
    let mut p = String::with_capacity(pb.len() + 1);
    p.push_str(path);
    p.push('/');
    url.set_path(&p);
  }
}
pub(crate) fn strip_trailing_slash(url: &Url) -> Url {
  if is_trailing_dir(url) {
    let mut u = url.clone();
    u.set_path(url.path().trim_end_matches('/'));
    u
  } else {
    url.clone()
  }
}
pub(crate) fn strip_to_dir(url: &mut Url) {
  url.set_query(None);
  url.set_fragment(None);
  ensure_trailing_slash(url);
}
pub(crate) fn rename_retry_delay_ms(attempt: usize) -> u64 {
  20 * (attempt as u64 + 1)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
fn retry_sync<T, E>(attempts: usize, mut f: impl FnMut() -> Result<T, (E, bool)>, mut on_retry: impl FnMut(usize)) -> Result<T, E> {
  for a in 0..attempts {
    match f() {
      Ok(v) => return Ok(v),
      Err((_, true)) if a + 1 < attempts => on_retry(a),
      Err((e, _)) => return Err(e),
    }
  }
  unreachable!()
}
async fn retry_async<T, E, Fut, W, WFut>(attempts: usize, mut f: impl FnMut() -> Fut, mut on_retry: W) -> Result<T, E>
where
  Fut: std::future::Future<Output = Result<T, (E, bool)>>,
  W: FnMut(usize) -> WFut,
  WFut: std::future::Future<Output = ()>,
{
  for a in 0..attempts {
    match f().await {
      Ok(v) => return Ok(v),
      Err((_, true)) if a + 1 < attempts => on_retry(a).await,
      Err((e, _)) => return Err(e),
    }
  }
  unreachable!()
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn retry_temp_alloc<T, E>(f: impl FnMut() -> Result<T, (E, bool)>) -> Result<T, E> {
  retry_sync(ATOMIC_TEMP_ATTEMPTS, f, |_| {})
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn retry_on_busy<T, E>(f: impl FnMut() -> Result<T, (E, bool)>, mut wait: impl FnMut(u64)) -> Result<T, E> {
  retry_sync(ATOMIC_RENAME_RETRIES + 1, f, |r| wait(rename_retry_delay_ms(r)))
}
pub(crate) async fn retry_temp_alloc_async<T, E, Fut: std::future::Future<Output = Result<T, (E, bool)>>>(f: impl FnMut() -> Fut) -> Result<T, E> {
  retry_async(ATOMIC_TEMP_ATTEMPTS, f, |_| std::future::ready(())).await
}
pub(crate) async fn retry_on_busy_async<T, E, Fut: std::future::Future<Output = Result<T, (E, bool)>>>(f: impl FnMut() -> Fut) -> Result<T, E> {
  retry_async(ATOMIC_RENAME_RETRIES + 1, f, |r| cordis_core::sleep_ms(rename_retry_delay_ms(r))).await
}
static TEMP_SEED: LazyLock<u64> = LazyLock::new(|| {
  let mut h = RandomState::new().build_hasher();
  h.write_u64(0x9e3779b97f4a7c15);
  h.finish()
});

pub(crate) fn next_temp_id() -> u64 {
  let seed = *TEMP_SEED;
  let mut z = seed.wrapping_add(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
  (z ^ (z >> 31)) & ((1u64 << 48) - 1)
}
pub(crate) const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn next_temp_name(avoid_leaf: &str) -> String {
  let avoid = avoid_leaf.trim_end_matches(['.', ' ']);
  let check_avoid = avoid.len() == 24;
  let mut id = next_temp_id();
  let mut buf = *b".cordis-000000000000.tmp";
  loop {
    let mut v = id;
    for slot in buf[8..20].iter_mut().rev() {
      *slot = HEX_LOWER[(v & 0xf) as usize];
      v >>= 4;
    }
    if let Ok(name) = std::str::from_utf8(&buf)
      && (!check_avoid || !name.eq_ignore_ascii_case(avoid))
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
fn valid_scheme(b: &[u8]) -> bool {
  !b.is_empty() && b[0].is_ascii_alphabetic() && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
}
#[inline]
pub fn is_url(p: &str) -> bool {
  let b = p.as_bytes();
  if b.len() < 3 || !b[0].is_ascii_alphabetic() {
    return false;
  }
  let mut i = 1;
  while i < b.len() {
    let c = b[i];
    if c == b':' {
      return i >= 2;
    }
    if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')) {
      return false;
    }
    i += 1;
  }
  false
}
pub fn is_scheme_only(s: &str) -> bool {
  s.strip_suffix(':').is_some_and(|st| valid_scheme(st.as_bytes()))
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
fn needs_name_encode(b: u8) -> bool {
  b <= 0x20 || matches!(b, b'%' | b'?' | b'#' | b'\\') || b >= 0x80
}
#[cfg(feature = "memory")]
pub(crate) fn push_encoded_path(out: &mut String, s: &str) {
  if s.as_bytes().iter().all(|&c| !needs_name_encode(c)) {
    out.push_str(s);
  } else {
    for chunk in utf8_percent_encode(s, NAME_ENCODE_SET) {
      out.push_str(chunk);
    }
  }
}
fn set_clean_rel_path(base: &Url, extra_len: usize, write_extra: impl FnOnce(&mut [u8]) -> usize) -> Option<Url> {
  let bp = base.path().as_bytes();
  let need_slash = !bp.ends_with(b"/");
  let total = bp.len() + usize::from(need_slash) + extra_len;
  if total <= 128 {
    let mut buf = [0u8; 128];
    buf[..bp.len()].copy_from_slice(bp);
    let mut pos = bp.len();
    if need_slash {
      buf[pos] = b'/';
      pos += 1;
    }
    pos += write_extra(&mut buf[pos..pos + extra_len]);
    let p = std::str::from_utf8(&buf[..pos]).ok()?;
    let mut out = base.clone();
    out.set_path(p);
    return Some(out);
  }
  None
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn join_rel_url(root: &Url, rel: &str) -> FsResult<Url> {
  if rel.is_empty() {
    return Ok(root.clone());
  }
  let b = rel.as_bytes();
  if b.iter().all(|&c| !needs_name_encode(c) && (root.scheme() != "file" || c != b'|')) {
    let base_path = root.path().trim_end_matches('/');
    let total = base_path.len() + 1 + b.len();
    if total <= 512 {
      let mut buf = [0u8; 512];
      buf[..base_path.len()].copy_from_slice(base_path.as_bytes());
      buf[base_path.len()] = b'/';
      buf[base_path.len() + 1..total].copy_from_slice(b);
      if let Ok(p) = std::str::from_utf8(&buf[..total]) {
        let mut out = root.clone();
        out.set_path(p);
        return Ok(out);
      }
    }
    let mut p = String::with_capacity(total);
    p.push_str(base_path);
    p.push('/');
    p.push_str(rel);
    let mut out = root.clone();
    out.set_path(&p);
    return Ok(out);
  }
  let mut cur = root.clone();
  for seg in rel.split('/') {
    cur = join_child_url(&cur, seg)?;
  }
  Ok(cur)
}
pub(crate) fn join_child_url(dir: &Url, name: &str) -> FsResult<Url> {
  let b = name.as_bytes();
  ensure(!b.is_empty() && b != b"." && b != b"..", || inv_path(dir, format!("invalid segment: {name:?}")))?;
  let mut clean = true;
  for &c in b {
    if c == b'/' {
      return Err(inv_path(dir, format!("invalid segment: {name:?}")));
    }
    if needs_name_encode(c) {
      clean = false;
    }
  }
  if b.len() == 2 && b[1] == b'|' && b[0].is_ascii_alphabetic() && dir.scheme() == "file" {
    return resolve_path([name], Some(dir));
  }
  if clean {
    let mut out = dir.clone();
    let ok = if let Ok(mut segs) = out.path_segments_mut() {
      segs.pop_if_empty().push(name);
      true
    } else {
      false
    };
    if ok {
      return Ok(out);
    }
  }
  let base_path = dir.path().trim_end_matches('/');
  let mut p = String::with_capacity(base_path.len() + 1 + name.len());
  p.push_str(base_path);
  p.push('/');
  for chunk in utf8_percent_encode(name, NAME_ENCODE_SET) {
    p.push_str(chunk);
  }
  let mut out = dir.clone();
  out.set_path(&p);
  Ok(out)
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
fn has_byte_swar(word: u64, byte: u8) -> bool {
  let mask = u64::from_ne_bytes([byte; 8]);
  let x = word ^ mask;
  (x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080) != 0
}

#[inline]
fn decode_percent_byte(b: &[u8], i: usize) -> Option<(u8, usize)> {
  if b[i] == b'%' {
    let hi = hex_nibble(*b.get(i + 1)?)?;
    let lo = hex_nibble(*b.get(i + 2)?)?;
    Some(((hi << 4) | lo, i + 3))
  } else {
    Some((b[i], i + 1))
  }
}

#[cold]
fn decode_percent_slow(b: &[u8], start: usize) -> Option<String> {
  let first = start + b[start..].iter().position(|&c| c == b'%')?;
  let mut out = Vec::with_capacity(b.len());
  out.extend_from_slice(&b[..first]);
  let mut i = first;
  while i < b.len() {
    let (byte, next) = decode_percent_byte(b, i)?;
    out.push(byte);
    i = next;
  }
  String::from_utf8(out).ok()
}

#[inline]
pub fn decode_percent_strict(input: &str) -> Option<String> {
  let b = input.as_bytes();
  let (chunks, rem) = b.as_chunks::<8>();
  let mut off = 0usize;
  for chunk in chunks {
    if has_byte_swar(u64::from_ne_bytes(*chunk), b'%') {
      return decode_percent_slow(b, off);
    }
    off += 8;
  }
  for &c in rem {
    if c == b'%' {
      return decode_percent_slow(b, off);
    }
  }
  Some(input.to_owned())
}
fn write_segments<'a>(names: impl IntoIterator<Item = &'a str>, base: &Url, out: &mut String) -> bool {
  let (mut count, mut last_was_dotdot) = (0usize, false);
  for n in names.into_iter().filter(|&n| !n.is_empty() && n != ".") {
    if count > 0 {
      out.push('/');
    }
    let b = n.as_bytes();
    if base.scheme() == "file" && b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'|' && (count == 0 || last_was_dotdot) {
      let mut probe = String::with_capacity(out.len() + 2);
      probe.push_str(out);
      probe.push_str(n);
      if base.join(&probe).is_ok_and(|u| u.path().len() == 3 && u.path().as_bytes()[0] == b'/' && u.path().as_bytes()[1] == b[0] && u.path().as_bytes()[2] == b':') {
        out.push(b[0] as char);
        out.push_str("%7C");
        last_was_dotdot = false;
        count += 1;
        continue;
      }
    }
    for chunk in utf8_percent_encode(n, NAME_ENCODE_SET) {
      out.push_str(chunk);
    }
    last_was_dotdot = n == "..";
    count += 1;
  }
  count > 0
}
#[inline]
fn is_simple_rel_path(s: &str, base: &Url) -> bool {
  let b = s.as_bytes();
  if b.is_empty() || b[0] == b'/' || b[0] == b'\\' {
    return false;
  }
  if base.query().is_some() || base.fragment().is_some() {
    return false;
  }
  let is_file = base.scheme() == "file";
  let mut seg_start = 0usize;
  let mut prev_slash = false;
  for (i, &c) in b.iter().enumerate() {
    if c == b'/' {
      if prev_slash {
        return false;
      }
      let seg = &b[seg_start..i];
      if seg == b"." || seg == b".." || (is_file && seg_start == 0 && seg.len() == 2 && seg[0].is_ascii_alphabetic() && seg[1] == b'|') {
        return false;
      }
      seg_start = i + 1;
      prev_slash = true;
    } else if c <= 0x20 || matches!(c, b'\\' | b'%' | b'?' | b'#' | b':') || c >= 0x80 {
      return false;
    } else {
      prev_slash = false;
    }
  }
  let tail = &b[seg_start..];
  !(tail == b"." || tail == b".." || (is_file && seg_start == 0 && tail.len() == 2 && tail[0].is_ascii_alphabetic() && tail[1] == b'|'))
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
      {
        let sb = s.as_bytes();
        if let Some(out) = set_clean_rel_path(base, sb.len(), |dst| {
          dst.copy_from_slice(sb);
          sb.len()
        }) {
          return Ok(out);
        }
        let mut out = base.clone();
        let ok = if let Ok(mut segs) = out.path_segments_mut() {
          segs.pop_if_empty().extend(s.split('/'));
          true
        } else {
          false
        };
        if ok {
          return Ok(out);
        }
      }
      if let PathInput::Segments(ns) = &input {
        let mut all_simple = !ns.is_empty() && base.query().is_none() && base.fragment().is_none();
        let is_file = base.scheme() == "file";
        for (idx, seg) in ns.iter().enumerate() {
          let sb = seg.as_bytes();
          if sb.is_empty() || sb == b"." || sb == b".." {
            return Err(bad("invalid segment", &input));
          }
          if idx == 0 && is_file && sb.len() == 2 && sb[1] == b'|' && sb[0].is_ascii_alphabetic() {
            all_simple = false;
          }
          for &c in sb {
            if c == b'/' {
              return Err(bad("invalid segment", &input));
            }
            if needs_name_encode(c) {
              all_simple = false;
            }
          }
        }
        if all_simple {
          let mut out = base.clone();
          let ok = if let Ok(mut segs) = out.path_segments_mut() {
            segs.pop_if_empty().extend(ns.iter().map(String::as_str));
            true
          } else {
            false
          };
          if ok {
            return Ok(out);
          }
        }
      }
      let mut dir = base.clone();
      strip_to_dir(&mut dir);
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
          } else if p.starts_with(['/', '\\']) {
            reference.push('/');
          } else {
            reference.push_str("./");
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
fn validate_decoded_segment(decoded: &[u8], check_utf8: bool, hierarchical: bool, url: &Url, href: &str) -> FsResult<()> {
  if check_utf8 && std::str::from_utf8(decoded).is_err() {
    return Err(inv_path(url, format!("invalid percent-encoding in {url}")));
  }
  ensure(!(hierarchical && decoded.contains(&b'/')), || inv_path(url, format!("encoded '/' disallowed: {href}")))?;
  ensure(decoded != b"." && decoded != b"..", || inv_path(url, format!("encoded dot segment disallowed: {href}")))
}
fn check_percent_segment(seg: &str, hierarchical: bool, url: &Url, href: &str) -> FsResult<()> {
  let b = seg.as_bytes();
  if b.len() <= 256 {
    let mut buf = [0u8; 256];
    let (mut i, mut len, mut has_non_ascii) = (0usize, 0usize, false);
    while i < b.len() {
      let (byte, next) = decode_percent_byte(b, i).ok_or_else(|| inv_path(url, format!("invalid percent-encoding in {url}")))?;
      i = next;
      has_non_ascii |= byte >= 0x80;
      buf[len] = byte;
      len += 1;
    }
    return validate_decoded_segment(&buf[..len], has_non_ascii, hierarchical, url, href);
  }
  let decoded = decode_percent_strict(seg).ok_or_else(|| inv_path(url, format!("invalid percent-encoding in {url}")))?;
  validate_decoded_segment(decoded.as_bytes(), false, hierarchical, url, href)
}
#[cold]
#[inline(never)]
fn err_query_frag(url: &Url, href: &str) -> FsError {
  inv_path(url, format!("query/fragment disallowed: {href}"))
}
#[cold]
#[inline(never)]
fn err_dot_seg(url: &Url, href: &str) -> FsError {
  inv_path(url, format!("dot segment disallowed: {href}"))
}
#[cold]
#[inline(never)]
fn assert_location_percent(path: &str, hierarchical: bool, url: &Url, href: &str) -> FsResult<()> {
  for seg in path.split('/') {
    if matches!(seg, "." | "..") {
      return Err(err_dot_seg(url, href));
    }
    if seg.as_bytes().contains(&b'%') {
      check_percent_segment(seg, hierarchical, url, href)?;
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
    return Err(err_query_frag(url, href));
  }
  let (chunks, _) = bytes.as_chunks::<8>();
  let mut i = 0usize;
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let m1 = w ^ 0x2525_2525_2525_2525;
    let m2 = w ^ 0x2e2e_2e2e_2e2e_2e2e;
    let hit = ((m1.wrapping_sub(0x0101_0101_0101_0101) & !m1) | (m2.wrapping_sub(0x0101_0101_0101_0101) & !m2)) & 0x8080_8080_8080_8080;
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
          return Err(err_dot_seg(url, href));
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
  b.len() == 24 && name[..8].eq_ignore_ascii_case(".cordis-") && name[20..].eq_ignore_ascii_case(".tmp") && b[8..20].iter().all(u8::is_ascii_hexdigit)
}
pub(crate) fn decoded_leaf(url: &Url, trim_slash: bool) -> String {
  let path = if trim_slash { url.path().trim_end_matches('/') } else { url.path() };
  let raw = path.rsplit('/').next().unwrap_or(if trim_slash { "" } else { path });
  percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned())
}
fn fast_parent_prefix(url: &Url) -> Option<&str> {
  (is_hierarchical(url) && url.query().is_none() && url.fragment().is_none()).then(|| url.as_str().rfind('/').map(|pos| &url.as_str()[..=pos])).flatten()
}
fn join_sibling_url(url: &Url, fast_par: Option<&str>, name: &str) -> FsResult<Url> {
  if let Some(par) = fast_par
    && par.len() + name.len() <= 512
  {
    let total = par.len() + name.len();
    let mut buf = [0u8; 512];
    buf[..par.len()].copy_from_slice(par.as_bytes());
    buf[par.len()..total].copy_from_slice(name.as_bytes());
    if let Ok(full) = std::str::from_utf8(&buf[..total])
      && let Ok(u) = Url::parse(full)
    {
      return Ok(u);
    }
  }
  url.join(name).map_err(|e| not_sup(url, format!("cannot stage beside {url}")).with_cause(e))
}
pub(crate) fn sibling_probe_url(url: &Url) -> FsResult<Url> {
  let name = if url.path().ends_with("/.cordis-000000000000.tmp") { ".cordis-000000000001.tmp" } else { ".cordis-000000000000.tmp" };
  join_sibling_url(url, fast_parent_prefix(url), name)
}

pub(crate) fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
  let leaf = decoded_leaf(url, false);
  let fast_par = fast_parent_prefix(url);
  loop {
    let name = next_temp_name(&leaf);
    let cand = join_sibling_url(url, fast_par, &name)?;
    if occupied.is_none_or(|o| o.as_str() != cand.as_str()) {
      return Ok(cand);
    }
  }
}
