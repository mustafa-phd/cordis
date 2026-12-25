use crate::error::{FsError, FsResult, ensure, inv_path, not_sup};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use std::{
  borrow::Cow,
  collections::{HashMap, HashSet, hash_map::RandomState},
  hash::{BuildHasher, Hasher},
  path::{Path, PathBuf},
  sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
  },
};
use url::Url;

#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct FastBuildHasher;

pub(crate) struct FastHasher(u64);

impl Hasher for FastHasher {
  #[inline]
  fn finish(&self) -> u64 {
    self.0 ^ (self.0 >> 33)
  }
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let mut h = self.0 ^ (bytes.len() as u64);
    let mut i = 0;
    while i + 8 <= bytes.len() {
      let chunk = u64::from_ne_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]);
      h = (h ^ chunk).wrapping_mul(0x9e3779b97f4a7c15);
      i += 8;
    }
    while i < bytes.len() {
      h = (h ^ u64::from(bytes[i])).wrapping_mul(0x100000001b3);
      i += 1;
    }
    self.0 = h;
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.0 = (self.0 ^ i).wrapping_mul(0x9e3779b97f4a7c15);
  }
  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.write_u64(i as u64);
  }
}

impl BuildHasher for FastBuildHasher {
  type Hasher = FastHasher;
  #[inline]
  fn build_hasher(&self) -> FastHasher {
    FastHasher(0xcbf29ce484222325)
  }
}

pub(crate) type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub(crate) type FastHashSet<T> = HashSet<T, FastBuildHasher>;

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
  if !url.path().ends_with('/') {
    let p = format!("{}/", url.path());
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
pub(crate) fn retry_temp_alloc<T, E>(exhausted: impl FnOnce() -> E, mut f: impl FnMut() -> Result<T, (E, bool)>) -> Result<T, E> {
  for a in 0..ATOMIC_TEMP_ATTEMPTS {
    match f() {
      Ok(v) => return Ok(v),
      Err((_, true)) if a + 1 < ATOMIC_TEMP_ATTEMPTS => {}
      Err((e, _)) => return Err(e),
    }
  }
  Err(exhausted())
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn retry_on_busy<T, E>(mut f: impl FnMut() -> Result<T, (E, bool)>, mut wait: impl FnMut(u64)) -> Result<T, E> {
  for r in 0..=ATOMIC_RENAME_RETRIES {
    match f() {
      Ok(v) => return Ok(v),
      Err((_, true)) if r < ATOMIC_RENAME_RETRIES => wait(rename_retry_delay_ms(r)),
      Err((e, _)) => return Err(e),
    }
  }
  unreachable!()
}
pub(crate) async fn retry_temp_alloc_async<T, E, Fut: std::future::Future<Output = Result<T, (E, bool)>>>(exhausted: impl FnOnce() -> E, mut f: impl FnMut() -> Fut) -> Result<T, E> {
  for a in 0..ATOMIC_TEMP_ATTEMPTS {
    match f().await {
      Ok(v) => return Ok(v),
      Err((_, true)) if a + 1 < ATOMIC_TEMP_ATTEMPTS => {}
      Err((e, _)) => return Err(e),
    }
  }
  Err(exhausted())
}
pub(crate) async fn retry_on_busy_async<T, E, Fut: std::future::Future<Output = Result<T, (E, bool)>>>(mut f: impl FnMut() -> Fut) -> Result<T, E> {
  for r in 0..=ATOMIC_RENAME_RETRIES {
    match f().await {
      Ok(v) => return Ok(v),
      Err((_, true)) if r < ATOMIC_RENAME_RETRIES => cordis_core::sleep_ms(rename_retry_delay_ms(r)).await,
      Err((e, _)) => return Err(e),
    }
  }
  unreachable!()
}
static TEMP_SEED: OnceLock<u64> = OnceLock::new();

pub(crate) fn next_temp_id() -> u64 {
  let seed = *TEMP_SEED.get_or_init(|| {
    let mut h = RandomState::new().build_hasher();
    h.write_u64(0x9e3779b97f4a7c15);
    h.finish()
  });
  let mut z = seed.wrapping_add(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
  (z ^ (z >> 31)) & ((1u64 << 48) - 1)
}
pub(crate) fn next_temp_name(avoid_leaf: &str) -> String {
  let avoid = avoid_leaf.trim_end_matches(['.', ' ']).to_ascii_lowercase();
  let mut id = next_temp_id();
  loop {
    let name = format!(".cordis-{id:012x}.tmp");
    if name != avoid {
      return name;
    }
    id = (id + 1) & ((1u64 << 48) - 1);
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathInput {
  Url(Url),
  Path(String),
  Segments(Vec<String>),
}
impl_from!(PathInput =>
  Url: |u| Self::Url(u),
  &Url: |u| Self::Url(u.clone()),
  String: |p| Self::Path(p),
  &str: |p| Self::Path(p.to_owned()),
  &Path: |p| Self::Path(p.to_string_lossy().into_owned()),
  PathBuf: |p| Self::Path(p.to_string_lossy().into_owned()),
  &PathBuf: |p| Self::Path(p.to_string_lossy().into_owned()),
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
pub fn is_url(p: &str) -> bool {
  p.as_bytes().iter().position(|&c| c == b':').is_some_and(|i| i >= 2 && valid_scheme(&p.as_bytes()[..i]))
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
pub(crate) fn join_child_url(dir: &Url, name: &str) -> FsResult<Url> {
  ensure(!name.is_empty() && name != "." && name != ".." && !name.contains('/'), || inv_path(dir, format!("invalid segment: {name:?}")))?;
  let b = name.as_bytes();
  if dir.scheme() == "file" && b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'|' {
    return resolve_path([name], Some(dir));
  }
  let base_path = dir.path().trim_end_matches('/');
  if b.iter().all(|&c| !needs_name_encode(c)) {
    let total = base_path.len() + 1 + name.len();
    if total <= 256 {
      let mut buf = [0u8; 256];
      buf[..base_path.len()].copy_from_slice(base_path.as_bytes());
      buf[base_path.len()] = b'/';
      buf[base_path.len() + 1..total].copy_from_slice(b);
      if let Ok(p) = std::str::from_utf8(&buf[..total]) {
        let mut out = dir.clone();
        out.set_path(p);
        return Ok(out);
      }
    }
    let mut p = String::with_capacity(total);
    p.push_str(base_path);
    p.push('/');
    p.push_str(name);
    let mut out = dir.clone();
    out.set_path(&p);
    return Ok(out);
  }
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
pub fn decode_percent_strict(input: &str) -> Option<String> {
  let b = input.as_bytes();
  let Some(mut i) = b.iter().position(|&c| c == b'%') else {
    return Some(input.to_owned());
  };
  loop {
    if !b.get(i + 1).is_some_and(u8::is_ascii_hexdigit) || !b.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
      return None;
    }
    match b[i + 3..].iter().position(|&c| c == b'%') {
      Some(rel) => i += 3 + rel,
      None => break,
    }
  }
  percent_decode_str(input).decode_utf8().ok().map(Cow::into_owned)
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
  match &input {
    PathInput::Url(u) => Ok(u.clone()),
    PathInput::Path(s) if is_url(s) => Url::parse(s).map_err(|e| FsError::invalid_path(None, format!("invalid URL {s:?}")).with_cause(e)),
    _ => {
      let base = base.ok_or_else(|| bad("missing base URL", &input))?;
      if let PathInput::Segments(ns) = &input {
        ensure(!ns.iter().any(|n| n.is_empty() || n == "." || n == ".." || n.contains('/')), || bad("invalid segment", &input))?;
      }
      ensure(is_hierarchical(base), || inv_path(base, format!("non-hierarchical {base}")))?;
      if let PathInput::Path(s) = &input
        && is_simple_rel_path(s, base)
      {
        let bs = base.as_str().trim_end_matches('/');
        let total = bs.len() + 1 + s.len();
        if total <= 512 {
          let mut buf = [0u8; 512];
          buf[..bs.len()].copy_from_slice(bs.as_bytes());
          buf[bs.len()] = b'/';
          buf[bs.len() + 1..total].copy_from_slice(s.as_bytes());
          if let Ok(full) = std::str::from_utf8(&buf[..total])
            && let Ok(parsed) = Url::parse(full)
          {
            return Ok(parsed);
          }
        }
        let bp = base.path().trim_end_matches('/');
        let mut p = String::with_capacity(bp.len() + 1 + s.len());
        p.push_str(bp);
        p.push('/');
        p.push_str(s);
        let mut out = base.clone();
        out.set_path(&p);
        return Ok(out);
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
        PathInput::Url(_) => unreachable!(),
      }
      dir.join(&reference).map_err(|e| bad("join failed", &input).with_cause(e))
    }
  }
}
#[inline]
fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}
fn check_percent_segment(seg: &str, hierarchical: bool, url: &Url, href: &str) -> FsResult<()> {
  let bytes = seg.as_bytes();
  if bytes.len() <= 256 {
    let mut buf = [0u8; 256];
    let mut out_len = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
      if bytes[i] == b'%' {
        let (Some(hi), Some(lo)) = (bytes.get(i + 1).and_then(|&b| hex_val(b)), bytes.get(i + 2).and_then(|&b| hex_val(b))) else {
          return Err(inv_path(url, format!("invalid percent-encoding in {url}")));
        };
        let dec = (hi << 4) | lo;
        if hierarchical && dec == b'/' {
          return Err(inv_path(url, format!("encoded '/' disallowed: {href}")));
        }
        buf[out_len] = dec;
        out_len += 1;
        i += 3;
      } else {
        buf[out_len] = bytes[i];
        out_len += 1;
        i += 1;
      }
    }
    let decoded = std::str::from_utf8(&buf[..out_len]).map_err(|_| inv_path(url, format!("invalid percent-encoding in {url}")))?;
    ensure(!matches!(decoded, "." | ".."), || inv_path(url, format!("encoded dot segment disallowed: {href}")))?;
    return Ok(());
  }
  let decoded = decode_percent_strict(seg).ok_or_else(|| inv_path(url, format!("invalid percent-encoding in {url}")))?;
  ensure(!(hierarchical && decoded.contains('/')), || inv_path(url, format!("encoded '/' disallowed: {href}")))?;
  ensure(!matches!(decoded.as_str(), "." | ".."), || inv_path(url, format!("encoded dot segment disallowed: {href}")))?;
  Ok(())
}
pub fn assert_location(url: &Url) -> FsResult<()> {
  let href = url.as_str();
  let sc_len = url.scheme().len();
  let path = url.path();
  let hierarchical = path.starts_with('/') || href.as_bytes().get(sc_len..sc_len + 3) == Some(b"://");
  if hierarchical {
    ensure(url.query().is_none() && url.fragment().is_none() && !href.ends_with(['?', '#']), || inv_path(url, format!("query/fragment disallowed: {href}")))?;
  }
  let bytes = path.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    match bytes[i] {
      b'%' => {
        for seg in path.split('/') {
          ensure(!matches!(seg, "." | ".."), || inv_path(url, format!("dot segment disallowed: {href}")))?;
          if seg.as_bytes().contains(&b'%') {
            check_percent_segment(seg, hierarchical, url, href)?;
          }
        }
        return Ok(());
      }
      b'.' if i == 0 || bytes[i - 1] == b'/' => {
        let next = bytes.get(i + 1).copied();
        if next.is_none() || next == Some(b'/') || (next == Some(b'.') && matches!(bytes.get(i + 2).copied(), None | Some(b'/'))) {
          return Err(inv_path(url, format!("dot segment disallowed: {href}")));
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
pub(crate) fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
  let leaf = decoded_leaf(url, false);
  loop {
    let cand = url.join(&next_temp_name(&leaf)).map_err(|e| not_sup(url, format!("cannot stage beside {url}")).with_cause(e))?;
    if occupied.is_none_or(|o| o.as_str() != cand.as_str()) {
      return Ok(cand);
    }
  }
}
