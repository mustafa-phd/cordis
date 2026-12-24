//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`) for Cordis.
#![forbid(unsafe_code)]

#[cfg(feature = "local")]
pub mod local;

pub use entry::{
  CopyOptions, DirEntry, EntryType, FileTimes, MkdirOptions, ReadOptions, ReaddirEntry, RealpathResult, RemoveOptions, ResolveAndStatResult, StatOptions, Stats, VersionedText, WalkEntry, WalkOptions,
  WriteOptions, WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter};
pub use glob::GlobMatcher;
pub use intercept::{FsIntercept, FsInterceptRule, FsPermissionSet, FsPolicy};
#[cfg(feature = "local")]
pub use local::LocalFs;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub use local::confine::{
  ConfineError, canonicalize_confined, canonicalize_under_canon_root, ensure_parent, has_traversal_or_abs, non_empty_parent, normalize_confined_rel_path, parent_dir_or_dot, read_bounded_bytes,
  read_bounded_bytes_async, read_bounded_string, read_bounded_string_async, read_bounded_string_display, read_bounded_string_in_dir, read_bounded_string_nofollow, resolve_relative_path,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub use local::safe_open::{
  self, CapDir, SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, is_symlink_io_error, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow,
  open_file_nofollow_in, open_file_nofollow_in_dir,
};
#[cfg(feature = "memory")]
pub use memory::{MemoryFs, MemoryTree};
pub use provider::{
  BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntryStream, FsProvider, OpContext, RangeCapability, ReadResult, SupportedOps, bytes_stream, collect_stream, empty_stream,
};
pub use watcher::{ChangeListener, ErrorListener, EventListener, ReadyListener, WatchDisposer, WatchEvent, WatchEventKind, WatchOptions, Watcher};

use cordis_core::{
  Scoped, Service,
  lock::{read, write},
  sleep_ms,
};
use futures_util::{
  StreamExt,
  stream::{self, BoxStream},
};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use std::{
  borrow::Cow,
  collections::{HashMap, HashSet, VecDeque, hash_map::RandomState},
  fmt,
  future::Future,
  hash::{BuildHasher, Hasher},
  path::{Path, PathBuf},
  sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicU64, Ordering},
  },
};
use url::Url;

const ATOMIC_TEMP_ATTEMPTS: usize = 16;
const ATOMIC_RENAME_RETRIES: usize = 10;
const MAX_COPY_DEPTH: usize = 64;
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
const MAX_LINKS: usize = 40;
const NAME_ENCODE_SET: &AsciiSet = &CONTROLS.remove(0x7F).add(b' ').add(b'%').add(b'?').add(b'#').add(b'\\');
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

macro_rules! impl_from {
  ($target:ty => $( $from:ty : |$v:ident| $body:expr ),+ $(,)?) => {
    $( impl From<$from> for $target { fn from($v: $from) -> Self { $body } } )+
  };
}

fn fserr(code: FsErrorCode, url: &Url, msg: impl Into<String>) -> FsError {
  FsError::new(code, Some(url.clone()), msg)
}
fn inv_path(url: &Url, msg: impl Into<String>) -> FsError {
  FsError::invalid_path(Some(url.clone()), msg)
}
fn denied(url: &Url, msg: impl Into<String>) -> FsError {
  FsError::intercept_denied(Some(url.clone()), msg)
}
fn not_sup(url: &Url, msg: impl Into<String>) -> FsError {
  FsError::not_supported(Some(url.clone()), msg)
}
fn ensure(ok: bool, err: impl FnOnce() -> FsError) -> FsResult<()> {
  if ok { Ok(()) } else { Err(err()) }
}
fn is_dir_url(u: &Url) -> bool {
  is_hierarchical(u) && u.path().ends_with('/')
}
fn ensure_trailing_slash(url: &mut Url) {
  if !url.path().ends_with('/') {
    let p = format!("{}/", url.path());
    url.set_path(&p);
  }
}
fn strip_trailing_slash(url: &Url) -> Url {
  if is_trailing_dir(url) {
    let mut u = url.clone();
    u.set_path(url.path().trim_end_matches('/'));
    u
  } else {
    url.clone()
  }
}
fn strip_to_dir(url: &mut Url) {
  url.set_query(None);
  url.set_fragment(None);
  ensure_trailing_slash(url);
}
fn clamp_range(start: Option<i64>, end: Option<i64>, len: u64) -> (u64, u64) {
  let c = |v: i64| if v < 0 { len.saturating_sub(v.unsigned_abs()) } else { (v as u64).min(len) };
  let a = start.map_or(0, c);
  (a, end.map_or(len, c).max(a))
}
fn rename_retry_delay_ms(attempt: usize) -> u64 {
  20 * (attempt as u64 + 1)
}
fn next_temp_id() -> u64 {
  let mut h = RandomState::new().build_hasher();
  h.write_u64(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
  h.finish() & ((1u64 << 48) - 1)
}
fn next_temp_name(avoid_leaf: &str) -> String {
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
fn validate_write_opts(opts: &WriteOptions, url: &Url) -> FsResult<()> {
  ensure(!(opts.exclusive && opts.if_match.is_some()), || inv_path(url, "cannot combine exclusive and ifMatch"))?;
  ensure(!(opts.atomic && opts.append), || inv_path(url, "cannot combine atomic and append"))
}
fn validate_atomic_target(stats: Option<&Stats>, req_url: &Url, dest_url: &Url, exclusive: bool) -> FsResult<()> {
  if let Some(st) = stats {
    ensure(st.entry_type != EntryType::Directory, || fserr(FsErrorCode::IsADirectory, req_url, "is a directory"))?;
    ensure(!exclusive, || fserr(FsErrorCode::AlreadyExists, dest_url, "file exists"))?;
    ensure(st.entry_type == EntryType::File, || not_sup(req_url, format!("cannot replace {:?}", st.entry_type)))?;
    ensure(st.mode.is_none_or(|m| (m & 0o222) != 0), || fserr(FsErrorCode::PermissionDenied, dest_url, "permission denied"))?;
  }
  Ok(())
}

pub mod error {
  use serde::{Deserialize, Serialize};
  use std::{fmt, sync::Arc};
  use url::Url;
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum FsErrorCode {
    NoProvider,
    NotSupported,
    NotFound,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    PermissionDenied,
    InterceptDenied,
    Busy,
    CrossesDevices,
    VersionMismatch,
    InvalidPath,
    Unknown,
  }
  impl fmt::Display for FsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "{self:?}")
    }
  }
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct FsError {
    pub code: FsErrorCode,
    pub url: Option<Box<Url>>,
    pub message: String,
    #[serde(skip)]
    cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
  }
  impl FsError {
    pub fn new(code: FsErrorCode, url: Option<Url>, message: impl Into<String>) -> Self {
      Self { code, url: url.map(Box::new), message: message.into(), cause: None }
    }
    pub fn url(&self) -> Option<&Url> {
      self.url.as_deref()
    }
    pub fn with_cause(mut self, c: impl std::error::Error + Send + Sync + 'static) -> Self {
      self.cause = Some(Arc::new(c));
      self
    }
    pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
      self.cause.as_deref()
    }
    pub fn not_supported(u: Option<Url>, m: impl Into<String>) -> Self {
      Self::new(FsErrorCode::NotSupported, u, m)
    }
    pub fn invalid_path(u: Option<Url>, m: impl Into<String>) -> Self {
      Self::new(FsErrorCode::InvalidPath, u, m)
    }
    pub fn intercept_denied(u: Option<Url>, m: impl Into<String>) -> Self {
      Self::new(FsErrorCode::InterceptDenied, u, m)
    }
  }
  impl PartialEq for FsError {
    fn eq(&self, o: &Self) -> bool {
      self.code == o.code && self.url == o.url && self.message == o.message
    }
  }
  impl Eq for FsError {}
  impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match &self.url {
        Some(u) => write!(f, "FsError({}, {}): {}", self.code, u, self.message),
        None => write!(f, "FsError({}): {}", self.code, self.message),
      }
    }
  }
  impl std::error::Error for FsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      self.cause.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
  }
  pub type FsResult<T> = Result<T, FsError>;
}

pub mod entry {
  use serde::{Deserialize, Serialize};
  use url::Url;
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum EntryType {
    File,
    Directory,
    Symlink,
    Other,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct Stats {
    pub entry_type: EntryType,
    pub size: u64,
    pub mtime_ms: i64,
    pub mode: Option<u32>,
    pub ino: Option<u64>,
    pub dev: Option<u64>,
    pub version: Option<String>,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct FileTimes {
    pub accessed_ms: Option<i64>,
    pub modified_ms: Option<i64>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DirEntry {
    pub name: String,
    pub entry_type: EntryType,
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct StatOptions {
    pub follow: bool,
  }
  impl Default for StatOptions {
    fn default() -> Self {
      Self { follow: true }
    }
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct MkdirOptions {
    pub recursive: bool,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RemoveOptions {
    pub recursive: bool,
    pub force: bool,
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct CopyOptions {
    pub recursive: bool,
    pub force: bool,
    pub error_on_exist: bool,
  }
  impl Default for CopyOptions {
    fn default() -> Self {
      Self { recursive: false, force: true, error_on_exist: false }
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct WriteOptions {
    pub exclusive: bool,
    pub mode: Option<u32>,
    pub atomic: bool,
    pub if_match: Option<String>,
    pub append: bool,
    pub sync: bool,
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WriteResult {
    pub version: Option<String>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct VersionedText {
    pub text: String,
    pub version: Option<String>,
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ReadOptions {
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub if_match: Option<String>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RealpathResult {
    pub url: Url,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ResolveAndStatResult {
    pub url: Url,
    pub stats: Stats,
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct ReaddirEntry {
    pub(super) name: String,
    pub(super) entry_type: EntryType,
  }
  impl ReaddirEntry {
    pub fn name(&self) -> String {
      self.name.clone()
    }
    pub fn entry_type(&self) -> EntryType {
      self.entry_type
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WalkOptions {
    pub min_depth: usize,
    pub max_depth: Option<usize>,
    pub follow_symlinks: bool,
    pub include_dirs: bool,
    pub max_entries: Option<usize>,
    pub exclude: Vec<String>,
  }
  impl Default for WalkOptions {
    fn default() -> Self {
      Self { min_depth: 0, max_depth: None, follow_symlinks: false, include_dirs: true, max_entries: None, exclude: Vec::new() }
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WalkEntry {
    pub url: Url,
    pub relative_path: String,
    pub entry_type: EntryType,
    pub depth: usize,
  }
  pub fn now_millis() -> i64 {
    cordis_core::now_epoch_ms() as i64
  }
}

fn match_version(url: &Url, stats: Option<&Stats>, if_match: &str, prefix: &str) -> FsResult<()> {
  let s = stats.ok_or_else(|| fserr(FsErrorCode::VersionMismatch, url, format!("missing {url}")))?;
  ensure(s.entry_type == EntryType::File, || fserr(FsErrorCode::VersionMismatch, url, format!("{url} is {:?}", s.entry_type)))?;
  match s.version.as_deref() {
    None => Err(fserr(FsErrorCode::Unknown, url, format!("{prefix} reports no version for {url}"))),
    Some(v) if v != if_match => Err(fserr(FsErrorCode::VersionMismatch, url, format!("{v:?} != {if_match:?}"))),
    Some(_) => Ok(()),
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
fn is_trailing_dir(url: &Url) -> bool {
  is_hierarchical(url) && !is_root_path(url) && url.path().ends_with('/')
}
fn split_parent_leaf(url: &Url) -> Option<(Url, String, bool)> {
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
fn append_encoded_segments(base: &Url, segs: &[String], trailing: bool) -> Url {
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
fn join_child_url(dir: &Url, name: &str) -> FsResult<Url> {
  ensure(!name.is_empty() && name != "." && name != ".." && !name.contains('/'), || inv_path(dir, format!("invalid segment: {name:?}")))?;
  let b = name.as_bytes();
  if dir.scheme() == "file" && b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'|' {
    return resolve_path([name], Some(dir));
  }
  let base_path = dir.path().trim_end_matches('/');
  let enc = utf8_percent_encode(name, NAME_ENCODE_SET);
  let mut p = String::with_capacity(base_path.len() + 1 + name.len());
  p.push_str(base_path);
  p.push('/');
  for chunk in enc {
    p.push_str(chunk);
  }
  let mut out = dir.clone();
  out.set_path(&p);
  Ok(out)
}
fn normalize_prefix(prefix: &str, check_hier: bool, kind: &str) -> FsResult<String> {
  if prefix.is_empty() || is_scheme_only(prefix) {
    return Ok(prefix.to_ascii_lowercase());
  }
  let url = Url::parse(prefix).map_err(|e| FsError::invalid_path(None, format!("invalid {kind} prefix {prefix:?}")).with_cause(e))?;
  assert_location(&url)?;
  let h = url.as_str();
  Ok(if (!check_hier || is_hierarchical(&url)) && !h.ends_with('/') { format!("{h}/") } else { h.to_owned() })
}
fn path_prefix_match(pre: &str, path: &str) -> bool {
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
pub fn assert_location(url: &Url) -> FsResult<()> {
  let href = url.as_str();
  let sc_len = url.scheme().len();
  let hierarchical = url.path().starts_with('/') || href.as_bytes().get(sc_len..sc_len + 3) == Some(b"://");
  if hierarchical {
    ensure(url.query().is_none() && url.fragment().is_none() && !href.ends_with(['?', '#']), || inv_path(url, format!("query/fragment disallowed: {href}")))?;
  }
  for seg in url.path().split('/') {
    ensure(!matches!(seg, "." | ".."), || inv_path(url, format!("dot segment disallowed: {href}")))?;
    if !seg.as_bytes().contains(&b'%') {
      continue;
    }
    let decoded = decode_percent_strict(seg).ok_or_else(|| inv_path(url, format!("invalid percent-encoding in {url}")))?;
    ensure(!(hierarchical && decoded.contains('/')), || inv_path(url, format!("encoded '/' disallowed: {href}")))?;
    ensure(!matches!(decoded.as_str(), "." | ".."), || inv_path(url, format!("encoded dot segment disallowed: {href}")))?;
  }
  Ok(())
}
pub fn is_temporary_file(name: &str) -> bool {
  let b = name.as_bytes();
  b.len() == 24 && name[..8].eq_ignore_ascii_case(".cordis-") && name[20..].eq_ignore_ascii_case(".tmp") && b[8..20].iter().all(u8::is_ascii_hexdigit)
}
fn decoded_leaf(url: &Url, trim_slash: bool) -> String {
  let path = if trim_slash { url.path().trim_end_matches('/') } else { url.path() };
  let raw = path.rsplit('/').next().unwrap_or(if trim_slash { "" } else { path });
  percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned())
}
fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
  let leaf = decoded_leaf(url, false);
  loop {
    let cand = url.join(&next_temp_name(&leaf)).map_err(|e| not_sup(url, format!("cannot stage beside {url}")).with_cause(e))?;
    if occupied.is_none_or(|o| o.as_str() != cand.as_str()) {
      return Ok(cand);
    }
  }
}
async fn stat_opt(url: &Url, prov: &dyn FsProvider, follow: bool, ctx: &OpContext) -> FsResult<Option<Stats>> {
  if !prov.supported_ops().stat {
    return Ok(None);
  }
  match prov.stat(url.clone(), follow, ctx).await {
    Ok(s) => Ok(Some(s)),
    Err(e) if e.code == FsErrorCode::NotFound => Ok(None),
    Err(e) => Err(e),
  }
}
async fn resolve_write_target(
  url: &Url, prefix: &str, prov: &dyn FsProvider, owns: &(impl Fn(&Url) -> bool + ?Sized), staged: bool, exclusive: bool, ctx: &OpContext,
) -> FsResult<(Url, Option<Stats>)> {
  let chk = |d: &Url| ensure(!staged || is_hierarchical(d), || not_sup(url, format!("cannot stage beside {d}")));
  if is_dir_url(url) {
    return Ok((url.clone(), None));
  }
  let stats = stat_opt(url, prov, false, ctx).await?;
  let parents = is_hierarchical(url) && !prefix.is_empty() && url.as_str().len() > prefix.len() && url.as_str()[prefix.len()..].contains('/');
  if !prov.supported_ops().realpath || (exclusive && stats.is_some()) || (!parents && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Symlink)) {
    chk(url)?;
    return Ok((url.clone(), stats));
  }
  let mut dest = prov.realpath(url.clone(), ctx).await?.url;
  if !owns(&dest)
    && !prefix.is_empty()
    && !prefix.ends_with(':')
    && let Ok(pu) = Url::parse(prefix)
    && pu.path() != "/"
  {
    let base = prov.realpath(pu.clone(), ctx).await?.url;
    let b = base.as_str().trim_end_matches('/');
    if dest.as_str() == b {
      dest = pu;
    } else if let Some(r) = dest.as_str().strip_prefix(b).and_then(|s| s.strip_prefix('/'))
      && let Ok(u) = Url::parse(&format!("{prefix}{r}"))
    {
      dest = u;
    }
  }
  ensure(owns(&dest), || fserr(FsErrorCode::CrossesDevices, url, format!("cross-mount write {url} -> {dest}")))?;
  if is_dir_url(&dest) {
    return Ok((dest, None));
  }
  chk(&dest)?;
  Ok((dest.clone(), stat_opt(&dest, prov, false, ctx).await?))
}

pub mod provider {
  use super::{
    CopyOptions, DirEntry, FileTimes, FsError, FsPolicy, FsResult, ReadOptions, RealpathResult, ResolveAndStatResult, StatOptions, Stats, WatchDisposer, Watcher, WriteOptions, WriteResult,
    append_encoded_segments, is_trailing_dir, split_parent_leaf,
  };
  use futures_util::{Stream, StreamExt, future::join_all, stream};
  use serde::{Deserialize, Serialize};
  use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
  };
  use url::Url;
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct OpContext {
    primary: Option<Arc<Path>>,
    secondary: Option<Arc<Path>>,
  }
  impl OpContext {
    pub const fn unconfined() -> Self {
      Self { primary: None, secondary: None }
    }
    pub fn confined(root: impl Into<PathBuf>) -> Self {
      Self { primary: Some(Arc::from(root.into().into_boxed_path())), secondary: None }
    }
    pub fn confined_pair(primary: impl Into<Option<PathBuf>>, secondary: impl Into<Option<PathBuf>>) -> Self {
      Self { primary: primary.into().map(|p| Arc::from(p.into_boxed_path())), secondary: secondary.into().map(|p| Arc::from(p.into_boxed_path())) }
    }
    pub(super) fn from_arcs(primary: Option<Arc<Path>>, secondary: Option<Arc<Path>>) -> Self {
      Self { primary, secondary }
    }
    pub fn primary_root(&self) -> Option<&Path> {
      self.primary.as_deref()
    }
    pub fn secondary_root(&self) -> Option<&Path> {
      self.secondary.as_deref()
    }
    pub fn is_confined(&self) -> bool {
      self.primary.is_some() || self.secondary.is_some()
    }
  }
  pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
  pub type ByteStream = Pin<Box<dyn Stream<Item = FsResult<Vec<u8>>> + Send>>;
  pub type DirEntryStream = Pin<Box<dyn Stream<Item = FsResult<DirEntry>> + Send>>;
  pub fn empty_stream() -> ByteStream {
    Box::pin(stream::empty())
  }
  pub fn bytes_stream(b: Vec<u8>) -> ByteStream {
    if b.is_empty() { empty_stream() } else { Box::pin(stream::once(async move { Ok(b) })) }
  }
  pub async fn collect_stream(mut s: ByteStream) -> FsResult<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    while let Some(chunk) = s.next().await.transpose()? {
      if !chunk.is_empty() {
        match &mut out {
          None => out = Some(chunk),
          Some(buf) => buf.extend_from_slice(&chunk),
        }
      }
    }
    Ok(out.unwrap_or_default())
  }
  pub struct ReadResult {
    pub stream: ByteStream,
    pub version: Option<String>,
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum RangeCapability {
    Unsigned,
    Signed,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub struct ConditionalCapabilities {
    pub stat: bool,
    pub read: bool,
    pub write: bool,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(default)]
  pub struct Capabilities {
    pub range: Option<RangeCapability>,
    pub atomic: bool,
    pub exclusive: bool,
    pub conditional: ConditionalCapabilities,
    pub append: bool,
    pub local_confinement: bool,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(default)]
  pub struct SupportedOps {
    pub read: bool,
    pub write: bool,
    pub rename: bool,
    pub remove: bool,
    pub stat: bool,
    pub readdir: bool,
    pub mkdir: bool,
    pub realpath: bool,
    pub watch: bool,
    pub set_permissions: bool,
    pub copy: bool,
    pub symlink: bool,
    pub read_link: bool,
    pub hard_link: bool,
    pub truncate: bool,
    pub set_times: bool,
  }
  impl SupportedOps {
    pub const ALL: Self = Self {
      read: true,
      write: true,
      rename: true,
      remove: true,
      stat: true,
      readdir: true,
      mkdir: true,
      realpath: true,
      watch: true,
      set_permissions: true,
      copy: true,
      symlink: true,
      read_link: true,
      hard_link: true,
      truncate: true,
      set_times: true,
    };
  }
  fn unsup<T: Send + 'static>(url: Url, op: &'static str) -> BoxFuture<'static, FsResult<T>> {
    Box::pin(async move { Err(FsError::not_supported(Some(url), format!("provider does not support {op}()"))) })
  }
  macro_rules! unsup_methods {
    ($(fn $name:ident(&self, $($arg:ident: $ty:ty),*) -> $ret:ty => $url:ident;)*) => {
      $(fn $name(&self, $($arg: $ty),*) -> BoxFuture<'_, FsResult<$ret>> { unsup($url, stringify!($name)) })*
    };
  }
  pub trait FsProvider: Send + Sync {
    fn capabilities(&self) -> Capabilities {
      Capabilities::default()
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps::default()
    }
    unsup_methods! {
      fn read(&self, url: Url, _o: ReadOptions, _ctx: &OpContext) -> ReadResult => url;
      fn write(&self, url: Url, _b: ByteStream, _o: WriteOptions, _ctx: &OpContext) -> WriteResult => url;
      fn rename(&self, src: Url, _d: Url, _ctx: &OpContext) -> () => src;
      fn remove(&self, url: Url, _r: bool, _ctx: &OpContext) -> () => url;
      fn stat(&self, url: Url, _f: bool, _ctx: &OpContext) -> Stats => url;
      fn readdir(&self, url: Url, _ctx: &OpContext) -> DirEntryStream => url;
      fn mkdir(&self, url: Url, _r: bool, _ctx: &OpContext) -> () => url;
      fn realpath(&self, url: Url, _ctx: &OpContext) -> RealpathResult => url;
      fn set_permissions(&self, url: Url, _m: u32, _ctx: &OpContext) -> () => url;
      fn copy(&self, src: Url, _d: Url, _ctx: &OpContext) -> u64 => src;
      fn symlink(&self, _t: String, link: Url, _ctx: &OpContext) -> () => link;
      fn read_link(&self, url: Url, _ctx: &OpContext) -> String => url;
      fn hard_link(&self, src: Url, _dst: Url, _ctx: &OpContext) -> () => src;
      fn truncate(&self, url: Url, _len: u64, _ctx: &OpContext) -> () => url;
      fn set_times(&self, url: Url, _times: FileTimes, _ctx: &OpContext) -> () => url;
    }
    fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      if opts.force { self.copy(src, dest, ctx) } else { unsup(src, "copy_with") }
    }
    fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      let ctx = ctx.clone();
      Box::pin(async move {
        let fl = follow || is_trailing_dir(&url);
        let canonical = if self.supported_ops().realpath {
          if !fl && let Some((p, l, tr)) = split_parent_leaf(&url) { append_encoded_segments(&self.realpath(p, &ctx).await?.url, &[l], tr) } else { self.realpath(url, &ctx).await?.url }
        } else {
          url
        };
        Ok(ResolveAndStatResult { stats: self.stat(canonical.clone(), follow, &ctx).await?, url: canonical })
      })
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
      let (urls, ctx) = (urls.to_vec(), ctx.clone());
      Box::pin(async move { join_all(urls.into_iter().map(|u| self.resolve_and_stat(u, opts.follow, &ctx))).await })
    }
    fn watch(&self, w: Arc<Watcher>) -> FsResult<WatchDisposer> {
      Err(FsError::not_supported(Some(w.url().clone()), "provider does not support watch()"))
    }
    fn resolve_watch_url(&self, _url: &Url) -> Option<FsResult<Url>> {
      None
    }
    fn resolve_watch_url_with_policy(&self, url: &Url, _policy: Option<&FsPolicy>) -> Option<FsResult<Url>> {
      self.resolve_watch_url(url)
    }
    fn resolve_policy_url(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, Option<FsResult<Url>>> {
      let res = self.resolve_watch_url(&url);
      Box::pin(async move { res })
    }
  }
}

pub enum WriteSource {
  Bytes(Vec<u8>),
  Stream(ByteStream),
}
impl_from!(WriteSource =>
  Vec<u8>: |b| Self::Bytes(b),
  &[u8]: |b| Self::Bytes(b.to_vec()),
  String: |t| Self::Bytes(t.into_bytes()),
  &str: |t| Self::Bytes(t.as_bytes().to_vec()),
  ByteStream: |s| Self::Stream(s),
);
#[derive(Clone)]
pub struct FileRef {
  fs: Fs,
  url: Url,
  range: Option<(Option<i64>, Option<i64>)>,
}
impl FileRef {
  pub fn url(&self) -> &Url {
    &self.url
  }
  pub fn name(&self) -> String {
    decoded_leaf(&self.url, true)
  }
  pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
    Self { fs: self.fs.clone(), url: self.url.clone(), range: Some((start, end)) }
  }
  pub fn stream(&self) -> FsResult<ByteStream> {
    self.stream_with(None)
  }
  pub fn stream_with(&self, if_match: Option<String>) -> FsResult<ByteStream> {
    self.fs.read_stream(&self.url, self.range, if_match)
  }
  pub async fn bytes(&self) -> FsResult<Vec<u8>> {
    collect_stream(self.stream()?).await
  }
  pub async fn text(&self) -> FsResult<String> {
    Ok(decode_utf8_strip_bom(self.bytes().await?))
  }
  pub async fn text_with_version(&self) -> FsResult<VersionedText> {
    let r = self.fs.open_read(&self.url, self.range, None)?.await?;
    Ok(VersionedText { text: decode_utf8_strip_bom(collect_stream(r.stream).await?), version: r.version })
  }
  fn reject_slice(&self, action: &str) -> FsResult<()> {
    ensure(self.range.is_none(), || inv_path(&self.url, format!("cannot {action} a slice")))
  }
  pub async fn write(&self, data: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.write_with(data, WriteOptions::default()).await
  }
  pub async fn write_with(&self, data: impl Into<WriteSource>, opts: WriteOptions) -> FsResult<WriteResult> {
    self.reject_slice("write")?;
    self.fs.write_source(&self.url, data.into(), opts).await
  }
}
impl fmt::Debug for FileRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("FileRef").field("url", &self.url.as_str()).field("range", &self.range).finish()
  }
}

pub mod intercept {
  use super::{FsResult, normalize_prefix};
  use serde::{Deserialize, Serialize};
  use std::{
    collections::HashMap,
    ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign},
  };
  use url::Url;
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
  pub struct FsPermissionSet(u8);
  impl FsPermissionSet {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const WATCH: Self = Self(4);
    pub const READ_WATCH: Self = Self(5);
    pub const ALL: Self = Self(7);
    pub const fn empty() -> Self {
      Self::NONE
    }
    pub const fn all() -> Self {
      Self::ALL
    }
    pub const fn is_empty(self) -> bool {
      self.0 == 0
    }
    pub const fn bits(self) -> u8 {
      self.0
    }
    pub const fn contains(self, o: Self) -> bool {
      (self.0 & o.0) == o.0
    }
    pub const fn intersects(self, o: Self) -> bool {
      (self.0 & o.0) != 0
    }
    pub const fn union(self, o: Self) -> Self {
      Self(self.0 | o.0)
    }
    pub const fn intersection(self, o: Self) -> Self {
      Self(self.0 & o.0)
    }
    pub const fn from_bits_truncate(bits: u8) -> Self {
      Self(bits & 7)
    }
  }
  macro_rules! impl_bitop {
    ($tr:ident, $fn:ident, $op:tt, $tr_a:ident, $fn_a:ident, $op_a:tt) => {
      impl $tr for FsPermissionSet { type Output = Self; fn $fn(self, r: Self) -> Self { Self(self.0 $op r.0) } }
      impl $tr_a for FsPermissionSet { fn $fn_a(&mut self, r: Self) { self.0 $op_a r.0; } }
    };
  }
  impl_bitop!(BitOr, bitor, |, BitOrAssign, bitor_assign, |=);
  impl_bitop!(BitAnd, bitand, &, BitAndAssign, bitand_assign, &=);
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct FsInterceptRule {
    pub prefix: String,
    pub permissions: FsPermissionSet,
  }
  impl FsInterceptRule {
    pub fn new(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
      Self { prefix: prefix.into(), permissions }
    }
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct FsIntercept {
    rules: Option<Vec<FsInterceptRule>>,
    base_url: Option<Url>,
  }
  impl FsIntercept {
    pub fn unrestricted() -> Self {
      Self::default()
    }
    pub fn deny_all() -> Self {
      Self { rules: Some(Vec::new()), base_url: None }
    }
    pub fn allow(p: impl Into<String>, perms: FsPermissionSet) -> Self {
      Self { rules: Some(vec![FsInterceptRule::new(p, perms)]), base_url: None }
    }
    pub fn with_rule(mut self, p: impl Into<String>, perms: FsPermissionSet) -> Self {
      self.rules.get_or_insert_with(Vec::new).push(FsInterceptRule::new(p, perms));
      self
    }
    pub fn with_scheme(self, s: &str, perms: FsPermissionSet) -> Self {
      let s = s.to_ascii_lowercase();
      self.with_rule(if s.ends_with(':') { s } else { format!("{s}:") }, perms)
    }
    pub fn with_base_url(mut self, base_url: Url) -> Self {
      self.base_url = Some(base_url);
      self
    }
    pub fn is_unrestricted(&self) -> bool {
      self.rules.is_none()
    }
    pub fn rules(&self) -> Option<&[FsInterceptRule]> {
      self.rules.as_deref()
    }
    pub fn base_url(&self) -> Option<&Url> {
      self.base_url.as_ref()
    }
    pub fn intersect(&self, other: &Self) -> Self {
      let base_url = other.base_url.clone().or_else(|| self.base_url.clone());
      let rules = match (&self.rules, &other.rules) {
        (None, r) | (r, None) => r.clone(),
        (Some(lhs), Some(rhs)) => {
          let (la, rb) = (normalize_rules(lhs, true).unwrap_or_default(), normalize_rules(rhs, true).unwrap_or_default());
          let (idx_a, idx_b) = (PolicyIndex::from_rules(&la), PolicyIndex::from_rules(&rb));
          let (mut out, mut seen) = (Vec::new(), HashMap::new());
          for (rules, idx) in [(&rb, &idx_a), (&la, &idx_b)] {
            for r in rules {
              merge_rule(&mut out, &mut seen, r.prefix.clone(), r.permissions & idx.ancestors_perms(&r.prefix), true);
            }
          }
          Some(out)
        }
      };
      Self { rules, base_url }
    }
  }
  fn merge_rule(out: &mut Vec<FsInterceptRule>, seen: &mut HashMap<String, usize>, prefix: String, perms: FsPermissionSet, skip_empty: bool) {
    if skip_empty && perms.is_empty() {
      return;
    }
    if let Some(&idx) = seen.get(&prefix) {
      out[idx].permissions |= perms;
    } else {
      seen.insert(prefix.clone(), out.len());
      out.push(FsInterceptRule::new(prefix, perms));
    }
  }
  fn normalize_rules(raw: &[FsInterceptRule], skip_invalid: bool) -> FsResult<Vec<FsInterceptRule>> {
    let (mut norm, mut seen) = (Vec::with_capacity(raw.len()), HashMap::with_capacity(raw.len()));
    for r in raw {
      if skip_invalid && r.permissions.is_empty() {
        continue;
      }
      let p = match normalize_prefix(&r.prefix, true, "intercept") {
        Ok(p) => p,
        Err(_) if skip_invalid => continue,
        Err(e) => return Err(e),
      };
      merge_rule(&mut norm, &mut seen, p, r.permissions, false);
    }
    Ok(norm)
  }
  fn trim_prefix_key(s: &str) -> &str {
    let min_len = s.find(':').map_or(0, |c| match s[c + 1..].strip_prefix("//") {
      Some(after) => after.find('/').map_or(s.len(), |rel| c + 4 + rel),
      None => c + 1 + usize::from(s[c + 1..].starts_with('/')),
    });
    &s[..s.trim_end_matches('/').len().max(min_len)]
  }
  pub(super) fn url_segments(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once(':')?;
    Some(if let Some(after) = rest.strip_prefix("//") {
      after.find('/').map_or((scheme, rest, ""), |s| (scheme, &rest[..2 + s], after[s + 1..].trim_end_matches('/')))
    } else if let Some(after) = rest.strip_prefix('/') {
      (scheme, "/", after.trim_end_matches('/'))
    } else {
      (scheme, "", rest.trim_end_matches('/'))
    })
  }
  pub(super) fn trie_segs<'a>(root_seg: &'a str, tail: &'a str) -> impl Iterator<Item = &'a str> {
    (!root_seg.is_empty()).then_some(root_seg).into_iter().chain((!tail.is_empty()).then(|| tail.split('/')).into_iter().flatten())
  }
  #[derive(Debug, Clone, Default)]
  struct PolicyNode {
    perms: FsPermissionSet,
    prefix_url: Option<Url>,
    #[cfg(not(target_arch = "wasm32"))]
    prefix_path: Option<std::sync::Arc<std::path::Path>>,
    children: HashMap<String, PolicyNode>,
  }
  #[derive(Debug, Clone, Default)]
  struct PolicyIndex {
    catch_all: FsPermissionSet,
    schemes: HashMap<String, FsPermissionSet>,
    prefixes: HashMap<String, PolicyNode>,
  }
  impl PolicyIndex {
    fn insert(&mut self, prefix: &str, perms: FsPermissionSet, store_key: bool) {
      if perms.is_empty() {
        return;
      }
      if prefix.is_empty() {
        self.catch_all |= perms;
      } else if let Some(sc) = prefix.strip_suffix(':') {
        *self.schemes.entry(sc.to_owned()).or_insert(FsPermissionSet::NONE) |= perms;
      } else if let Some((sc, root_seg, tail)) = url_segments(prefix) {
        let node = trie_segs(root_seg, tail).fold(self.prefixes.entry(sc.to_owned()).or_default(), |n, s| n.children.entry(s.to_owned()).or_default());
        node.perms |= perms;
        if store_key && node.prefix_url.is_none() {
          node.prefix_url = Url::parse(trim_prefix_key(prefix)).ok();
          #[cfg(not(target_arch = "wasm32"))]
          {
            node.prefix_path = node.prefix_url.as_ref().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| std::sync::Arc::from(p.into_boxed_path()));
          }
        }
      }
    }
    fn from_rules(rules: &[FsInterceptRule]) -> Self {
      let mut idx = Self::default();
      rules.iter().for_each(|r| idx.insert(&r.prefix, r.permissions, false));
      idx
    }
    fn base_perms(&self, sc: &str) -> FsPermissionSet {
      self.catch_all | self.schemes.get(sc).copied().unwrap_or(FsPermissionSet::NONE)
    }
    fn ancestors_perms(&self, prefix: &str) -> FsPermissionSet {
      if prefix.is_empty() {
        return self.catch_all;
      }
      if let Some(sc) = prefix.strip_suffix(':') {
        return self.base_perms(sc);
      }
      let Some((sc, root_seg, tail)) = url_segments(prefix) else { return self.catch_all };
      let mut g = self.base_perms(sc);
      let Some(mut node) = self.prefixes.get(sc) else { return g };
      for seg in trie_segs(root_seg, tail) {
        let Some(next) = node.children.get(seg) else { break };
        (node, g) = (next, g | next.perms);
      }
      g
    }
    fn match_trie(&self, url: &Url, req: FsPermissionSet) -> Option<&PolicyNode> {
      let (mut g, mut node, (_, root_seg, tail)) = (self.base_perms(url.scheme()), self.prefixes.get(url.scheme())?, url_segments(url.as_str())?);
      for seg in trie_segs(root_seg, tail) {
        node = node.children.get(seg)?;
        if !node.perms.is_empty() && node.prefix_url.is_some() {
          g |= node.perms;
          if g.contains(req) {
            return Some(node);
          }
        }
      }
      None
    }
  }
  #[derive(Debug, Clone)]
  pub struct FsPolicy {
    intercept: FsIntercept,
    unrestricted: bool,
    index: PolicyIndex,
  }
  impl FsPolicy {
    pub fn compile(intercept: FsIntercept) -> FsResult<Self> {
      let (unrestricted, mut index) = (intercept.rules.is_none(), PolicyIndex::default());
      let norm = intercept.rules.as_deref().map(|raw| normalize_rules(raw, false)).transpose()?;
      if let Some(ref rules) = norm {
        rules.iter().for_each(|r| index.insert(&r.prefix, r.permissions, true));
      }
      Ok(Self { intercept: FsIntercept { rules: norm, base_url: intercept.base_url }, unrestricted, index })
    }
    pub fn intercept(&self) -> &FsIntercept {
      &self.intercept
    }
    pub fn permits(&self, url: &Url, req: FsPermissionSet) -> bool {
      self.unrestricted || req.is_empty() || self.index.base_perms(url.scheme()).contains(req) || self.index.match_trie(url, req).is_some()
    }
    pub(super) fn requires_local_confinement(&self, url: &Url, req: FsPermissionSet) -> bool {
      !self.unrestricted && !req.is_empty() && url.scheme() == "file" && !self.index.base_perms("file").contains(req)
    }
    pub fn confinement_root(&self, url: &Url, req: FsPermissionSet) -> Option<Url> {
      self.requires_local_confinement(url, req).then(|| self.index.match_trie(url, req)).flatten().and_then(|n| n.prefix_url.clone())
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn check_and_confinement_path(&self, url: &Url, req: FsPermissionSet) -> Result<Option<std::sync::Arc<std::path::Path>>, ()> {
      if self.unrestricted || req.is_empty() || self.index.base_perms(url.scheme()).contains(req) {
        return Ok(None);
      }
      let node = self.index.match_trie(url, req).ok_or(())?;
      if url.scheme() == "file" { Ok(Some(node.prefix_path.clone().ok_or(())?)) } else { Ok(None) }
    }
  }
}

pub mod watcher {
  use super::{FsError, FsPermissionSet, FsPolicy, WatchFilter, is_temporary_file};
  use cordis_core::lock::{read, write};
  use serde::{Deserialize, Serialize};
  use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
  };
  use url::Url;
  pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
  pub type EventListener = Arc<dyn Fn(WatchEvent) + Send + Sync>;
  pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
  pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
  pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;
  #[derive(Debug, Clone, Default)]
  pub struct WatchOptions {
    pub filter: Option<WatchFilter>,
    pub debounce_ms: Option<u64>,
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum WatchEventKind {
    Create,
    Modify,
    Remove,
    Any,
    CreateDir,
    RemoveDir,
  }
  impl WatchEventKind {
    pub const fn is_dir(self) -> bool {
      matches!(self, Self::CreateDir | Self::RemoveDir)
    }
    pub const fn is_file(self) -> bool {
      !self.is_dir()
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub struct WatchEvent {
    pub url: Url,
    pub kind: WatchEventKind,
  }
  impl WatchEvent {
    pub const fn is_dir(&self) -> bool {
      self.kind.is_dir()
    }
    pub const fn is_file(&self) -> bool {
      self.kind.is_file()
    }
  }
  enum Hook {
    Change(ChangeListener),
    Event(EventListener),
    Ready(ReadyListener),
    Error(ErrorListener),
  }
  #[derive(Default)]
  struct State {
    next_id: u64,
    hooks: HashMap<u64, Hook>,
    ready: bool,
    closed: bool,
    disposer: Option<WatchDisposer>,
    unregister: Option<WatchDisposer>,
  }
  pub struct Watcher {
    url: Url,
    options: WatchOptions,
    policy: Option<Arc<FsPolicy>>,
    state: RwLock<State>,
  }
  impl Watcher {
    pub fn new(url: Url, options: WatchOptions) -> Self {
      Self { url, options, policy: None, state: RwLock::new(State::default()) }
    }
    pub fn with_policy(mut self, p: Option<Arc<FsPolicy>>) -> Self {
      self.policy = p;
      self
    }
    pub fn url(&self) -> &Url {
      &self.url
    }
    pub fn options(&self) -> &WatchOptions {
      &self.options
    }
    pub fn policy(&self) -> Option<&Arc<FsPolicy>> {
      self.policy.as_ref()
    }
    pub fn is_ready(&self) -> bool {
      read(&self.state).ready
    }
    pub fn is_closed(&self) -> bool {
      read(&self.state).closed
    }
    fn replace_slot(&self, d: Option<WatchDisposer>, slot: impl FnOnce(&mut State) -> &mut Option<WatchDisposer>) -> Option<WatchDisposer> {
      let mut s = write(&self.state);
      if s.closed { d } else { std::mem::replace(slot(&mut s), d) }
    }
    pub(super) fn set_disposer(&self, d: Option<WatchDisposer>) -> Option<WatchDisposer> {
      self.replace_slot(d, |s| &mut s.disposer)
    }
    pub(super) fn set_unregister(&self, u: Option<WatchDisposer>) -> Option<WatchDisposer> {
      self.replace_slot(u, |s| &mut s.unregister)
    }
    pub fn on_change(self: &Arc<Self>, l: impl Fn(Url) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
      self.add_hook(Hook::Change(Arc::new(l))).0
    }
    pub fn on_event(self: &Arc<Self>, l: impl Fn(WatchEvent) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
      self.add_hook(Hook::Event(Arc::new(l))).0
    }
    pub fn on_error(self: &Arc<Self>, l: impl Fn(FsError) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
      self.add_hook(Hook::Error(Arc::new(l))).0
    }
    pub fn on_ready(self: &Arc<Self>, l: impl Fn() + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
      let cb: ReadyListener = Arc::new(l);
      let (unsub, ready) = self.add_hook(Hook::Ready(Arc::clone(&cb)));
      ready.then(|| cb());
      unsub
    }
    fn add_hook(self: &Arc<Self>, hook: Hook) -> (Box<dyn FnOnce() + Send>, bool) {
      let (id, ready) = {
        let mut s = write(&self.state);
        if s.closed {
          return (Box::new(|| {}), false);
        }
        s.next_id += 1;
        let id = s.next_id;
        s.hooks.insert(id, hook);
        (id, s.ready)
      };
      let weak = Arc::downgrade(self);
      (Box::new(move || weak.upgrade().into_iter().for_each(|w| _ = write(&w.state).hooks.remove(&id))), ready)
    }
    fn dispatch<T: Clone>(ls: &[Arc<dyn Fn(T) + Send + Sync>], val: T) {
      if let Some((last, rest)) = ls.split_last() {
        rest.iter().for_each(|l| l(val.clone()));
        last(val);
      }
    }
    pub fn emit_event(&self, ev: WatchEvent) {
      if (ev.url.as_str() != self.url.as_str() && is_temporary_file(ev.url.path().rsplit('/').next().unwrap_or("")))
        || self.policy.as_ref().is_some_and(|p| !p.permits(&ev.url, FsPermissionSet::WATCH))
      {
        return;
      }
      let (evs, chs) = {
        let s = read(&self.state);
        if s.closed || s.hooks.is_empty() {
          return;
        }
        let (mut e, mut c) = (Vec::new(), Vec::new());
        for h in s.hooks.values() {
          match h {
            Hook::Event(f) => e.push(Arc::clone(f)),
            Hook::Change(f) if ev.is_file() => c.push(Arc::clone(f)),
            _ => {}
          }
        }
        (e, c)
      };
      if chs.is_empty() {
        Self::dispatch(&evs, ev);
      } else {
        Self::dispatch(&evs, ev.clone());
        Self::dispatch(&chs, ev.url);
      }
    }
    pub fn emit_ready(&self) {
      let ls: Vec<_> = {
        let mut s = write(&self.state);
        if s.closed || s.ready {
          return;
        }
        s.ready = true;
        s.hooks.values().filter_map(|h| if let Hook::Ready(f) = h { Some(Arc::clone(f)) } else { None }).collect()
      };
      ls.into_iter().for_each(|l| l());
    }
    pub fn emit_error(&self, err: FsError) {
      let ls: Vec<_> = {
        let s = read(&self.state);
        if s.closed {
          return;
        }
        s.hooks.values().filter_map(|h| if let Hook::Error(f) = h { Some(Arc::clone(f)) } else { None }).collect()
      };
      Self::dispatch(&ls, err);
    }
    pub fn dispose(&self) {
      let (d, u) = {
        let mut s = write(&self.state);
        if s.closed {
          return;
        }
        s.closed = true;
        s.hooks.clear();
        (s.disposer.take(), s.unregister.take())
      };
      [d, u].into_iter().flatten().for_each(|f| f());
    }
  }
  impl Drop for Watcher {
    fn drop(&mut self) {
      self.dispose();
    }
  }
}

pub mod glob {
  use super::{FsError, FsResult};
  use std::collections::HashSet;
  const MAX_BRACE_DEPTH: usize = 16;
  const MAX_EXPANDED: usize = 4096;

  #[derive(Debug, Clone, Default)]
  pub struct GlobMatcher {
    literals: HashSet<String>,
    dir_literals: HashSet<String>,
    patterns: Vec<(String, Option<usize>, bool)>,
    unbounded_depth: bool,
    max_pat_depth: usize,
    cost: usize,
  }
  impl GlobMatcher {
    pub fn try_new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> FsResult<Self> {
      let mut m = Self::default();
      raw.into_iter().try_for_each(|r| m.push_raw(r.as_ref()))?;
      Ok(m)
    }
    pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> Self {
      let mut m = Self::default();
      raw.into_iter().for_each(|r| _ = m.push_raw(r.as_ref()));
      m
    }
    fn matches_inner(&self, path: &str, is_dir: bool) -> bool {
      let n = path.trim_start_matches('/');
      if n.is_empty() {
        return false;
      }
      if self.literals.contains(n) || (is_dir && self.dir_literals.contains(n)) {
        return true;
      }
      let hit = |(fg, pre, _): &(String, Option<usize>, bool), p: &str| fast_glob::glob_match(fg, p) || pre.is_some_and(|k| fast_glob::glob_match(&fg[..k], p));
      if self.patterns.iter().any(|pat| hit(pat, n)) {
        return true;
      }
      if is_dir && self.patterns.iter().any(|pat| pat.2) {
        let mut ws = String::with_capacity(n.len() + 1);
        ws.push_str(n);
        ws.push('/');
        return self.patterns.iter().any(|pat| pat.2 && hit(pat, &ws));
      }
      false
    }
    pub fn is_match(&self, path: &str) -> bool {
      self.matches_inner(path, false)
    }
    pub(super) fn is_match_dir(&self, path: &str) -> bool {
      self.matches_inner(path, true)
    }
    pub fn max_depth(&self) -> Option<usize> {
      if self.unbounded_depth {
        return None;
      }
      if self.literals.is_empty() && self.patterns.is_empty() {
        return Some(0);
      }
      let lit_max = self.literals.iter().map(|l| l.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1).max().unwrap_or(0);
      Some(lit_max.max(self.max_pat_depth))
    }
    fn push_raw(&mut self, raw: &str) -> FsResult<()> {
      let t = raw.trim_start_matches('/');
      if t.is_empty() {
        return Ok(());
      }
      if let Some(lit) = as_literal(t, true) {
        if let Some(d) = lit.strip_suffix('/').filter(|d| !d.is_empty()) {
          self.dir_literals.insert(d.to_owned());
        }
        self.literals.insert(lit);
        return Ok(());
      }
      if validate_pat(t, raw, true, &mut self.cost)? {
        return Ok(());
      }
      let norm = normalize_leading(t);
      let fg = to_fast_glob(&norm, true);
      if fast_glob::validate(&fg).is_err() {
        return Ok(());
      }
      match raw_max_slashes(&norm) {
        Some(s) => self.max_pat_depth = self.max_pat_depth.max(s + 1),
        None => self.unbounded_depth = true,
      }
      let pre = fg_globstar_prefix(&fg);
      let trail = norm.ends_with('/') || norm.ends_with("/}");
      self.patterns.push((fg, pre, trail));
      Ok(())
    }
  }

  pub(super) fn fg_globstar_prefix(fg: &str) -> Option<usize> {
    fg.strip_suffix("/**").filter(|p| p.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0).map(|mut p| {
      while let Some(n) = p.strip_suffix("/**") {
        p = n;
      }
      p.len()
    })
  }
  pub(super) fn validate_pat(s: &str, orig: &str, braces: bool, cost: &mut usize) -> FsResult<bool> {
    let (b, mut i, mut stack, mut dangling) = (s.as_bytes(), 0, Vec::<usize>::new(), false);
    while i < b.len() {
      *cost = cost.saturating_add(1);
      match b[i] {
        b'\\' => match s[i + 1..].chars().next() {
          Some(c) => i += 1 + c.len_utf8(),
          None => (dangling, i) = (true, i + 1),
        },
        b'{' if braces => (stack.push(0), i += 1).0,
        b'}' if braces => {
          if let Some(child) = stack.pop() {
            let d = child + 1;
            if d > MAX_BRACE_DEPTH {
              return Err(FsError::invalid_path(None, format!("brace depth > {MAX_BRACE_DEPTH} in {orig:?}")));
            }
            stack.last_mut().into_iter().for_each(|p| *p = (*p).max(d));
          }
          i += 1;
        }
        _ => i += s[i..].chars().next().map_or(1, char::len_utf8),
      }
    }
    if *cost > MAX_EXPANDED {
      return Err(FsError::invalid_path(None, format!("glob {orig:?} exceeds cap {MAX_EXPANDED}")));
    }
    Ok(dangling)
  }
  pub(super) fn to_fast_glob(norm: &str, braces: bool) -> String {
    let (mut out, mut cs) = (String::with_capacity(norm.len() + 4), norm.chars().peekable());
    if cs.peek() == Some(&'!') {
      out.push('\\');
    }
    while let Some(c) = cs.next() {
      match c {
        '\\' => {
          if let Some(n) = cs.next() {
            if matches!(n, '\\' | '*' | '?' | '[' | ']' | '{' | '}' | ',' | '!') {
              out.push('\\');
            }
            out.push(n);
          }
        }
        '{' | '}' if !braces => (out.push('\\'), out.push(c)).0,
        _ => out.push(c),
      }
    }
    out
  }
  fn find_brace(s: &str) -> Option<(Vec<&str>, usize)> {
    let (b, mut i, mut nest, mut start, mut alts) = (s.as_bytes(), 1, 0usize, 1, Vec::new());
    while i < b.len() {
      match b[i] {
        b'\\' => i = (i + 2).min(b.len()),
        b'{' => (nest, i) = (nest + 1, i + 1),
        b',' if nest == 0 => (alts.push(&s[start..i]), start = i + 1, i += 1).0,
        b'}' if nest == 0 => {
          alts.push(&s[start..i]);
          return Some((alts, i + 1));
        }
        b'}' => (nest, i) = (nest - 1, i + 1),
        _ => i += 1,
      }
    }
    None
  }
  fn normalize_leading(s: &str) -> String {
    let t = s.trim_start_matches('/');
    if t.starts_with('{')
      && let Some((alts, len)) = find_brace(t)
    {
      return format!("{{{}}}{}", alts.into_iter().map(normalize_leading).collect::<Vec<_>>().join(","), &t[len..]);
    }
    t.to_owned()
  }
  fn raw_max_slashes(s: &str) -> Option<usize> {
    let (b, mut i, mut slashes) = (s.as_bytes(), 0, 0usize);
    while i < b.len() {
      match b[i] {
        b'\\' => i = (i + 2).min(b.len()),
        b'{' => match find_brace(&s[i..]) {
          Some((alts, len)) => (slashes += alts.into_iter().try_fold(0usize, |m, a| Some(m.max(raw_max_slashes(a)?)))?, i += len).0,
          None => i += 1,
        },
        b'*' => {
          let (ps, mut j) = (i == 0 || b[i - 1] == b'/', i);
          while j < b.len() && b[j] == b'*' {
            j += 1;
          }
          if j - i == 2 && ps && (j == b.len() || b[j] == b'/') {
            return None;
          }
          i = j;
        }
        b'/' => (slashes, i) = (slashes + 1, i + 1),
        _ => i += 1,
      }
    }
    Some(slashes)
  }
  pub(super) fn as_literal(s: &str, braces: bool) -> Option<String> {
    if !s.as_bytes().contains(&b'\\') {
      return (!s.as_bytes().iter().any(|&b| matches!(b, b'*' | b'?' | b'[') || (braces && b == b'{'))).then(|| s.to_owned());
    }
    let (mut out, mut cs) = (String::with_capacity(s.len()), s.chars());
    while let Some(c) = cs.next() {
      match c {
        '\\' => out.push(cs.next()?),
        '*' | '?' | '[' => return None,
        '{' if braces => return None,
        _ => out.push(c),
      }
    }
    Some(out)
  }
}

pub mod filter {
  use super::{
    FsError, FsResult,
    glob::{as_literal, fg_globstar_prefix, to_fast_glob, validate_pat},
    path_prefix_match,
  };
  use std::sync::Arc;
  pub type FilterPredicate = Arc<dyn Fn(&str, bool) -> bool + Send + Sync>;
  #[derive(Clone)]
  pub enum WatchFilter {
    Patterns(Vec<String>),
    Predicate(FilterPredicate),
  }
  impl std::fmt::Debug for WatchFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      match self {
        Self::Patterns(p) => f.debug_tuple("Patterns").field(p).finish(),
        Self::Predicate(_) => f.write_str("Predicate(<fn>)"),
      }
    }
  }
  pub enum CompiledWatchFilter {
    Patterns(FilterPredicate),
    Predicate(FilterPredicate),
  }
  impl CompiledWatchFilter {
    pub fn compile(filter: &WatchFilter) -> FsResult<Self> {
      let WatchFilter::Patterns(entries) = filter else {
        return Ok(match filter {
          WatchFilter::Predicate(p) => Self::Predicate(Arc::clone(p)),
          _ => unreachable!(),
        });
      };
      let mut rules = Vec::with_capacity(entries.len());
      for entry in entries {
        let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
        let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
        let base: Vec<_> = segs.iter().map_while(|s| as_literal(s, false)).collect();
        let pat = if base.len() < segs.len() {
          let joined = segs.join("/");
          let fg = (!validate_pat(&joined, &joined, false, &mut 0)?).then(|| to_fast_glob(&joined, false)).filter(|fg| fast_glob::validate(fg).is_ok());
          Some(fg.map(|fg| {
            let pre = fg_globstar_prefix(&fg);
            (fg, pre)
          }))
        } else {
          None
        };
        rules.push((neg, base.join("/"), pat));
      }
      let pred: FilterPredicate = Arc::new(move |path: &str, is_dir: bool| {
        let best = rules.iter().enumerate().rev().find(|(_, (_, base, pat))| {
          path_prefix_match(base, path)
            && match pat {
              None => true,
              Some(None) => false,
              Some(Some((fg, pre))) => matches_upward(fg, *pre, path, base.len()),
            }
        });
        if best.is_some_and(|(_, (neg, _, _))| !*neg) {
          return true;
        }
        if !is_dir {
          return false;
        }
        let min_idx = best.map_or(0, |(i, _)| i + 1);
        rules[min_idx..].iter().any(|(neg, base, _)| !*neg && (path.is_empty() || path_prefix_match(base, path) || path_prefix_match(path, base)))
      });
      Ok(Self::Patterns(pred))
    }
    pub fn matches(&self, rel: &str, is_dir: bool) -> bool {
      match self {
        Self::Patterns(p) => p(rel, is_dir),
        Self::Predicate(p) => rel.match_indices('/').all(|(i, _)| p(&rel[..i], true)) && p(rel, is_dir),
      }
    }
  }
  fn norm_rel(raw: &str) -> Option<Vec<&str>> {
    (!raw.starts_with('/')).then_some(())?;
    raw.split('/').try_fold(Vec::new(), |mut segs, s| {
      if s == ".." {
        segs.pop()?;
      } else if !s.is_empty() && s != "." {
        segs.push(s);
      }
      Some(segs)
    })
  }
  fn matches_upward(fg: &str, pre: Option<usize>, path: &str, min_len: usize) -> bool {
    let mut end = path.len();
    while end >= min_len {
      let slice = path[..end].trim_start_matches('/');
      if fast_glob::glob_match(fg, slice) || pre.is_some_and(|k| fast_glob::glob_match(&fg[..k], slice)) {
        return true;
      }
      match path[..end].rfind('/') {
        Some(pos) if pos > 0 && pos >= min_len => end = pos,
        _ => break,
      }
    }
    false
  }
}

fn op_ctx(root: Option<Arc<Path>>) -> OpContext {
  OpContext::from_arcs(root, None)
}
#[derive(Clone)]
struct Mount {
  id: u64,
  prefix: String,
  provider: Arc<dyn FsProvider>,
}
impl Mount {
  fn require_op(&self, chk: fn(SupportedOps) -> bool, name: &str, url: &Url) -> FsResult<()> {
    ensure(chk(self.provider.supported_ops()), || not_sup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)))
  }
}
#[derive(Default)]
struct MountNode {
  mount: Option<Mount>,
  children: HashMap<String, MountNode>,
}
impl MountNode {
  fn remove_path(&mut self, segs: &[&str]) -> bool {
    match segs.split_first() {
      None => self.mount = None,
      Some((&first, rest)) => {
        if let Some(child) = self.children.get_mut(first)
          && child.remove_path(rest)
        {
          self.children.remove(first);
        }
      }
    }
    self.mount.is_none() && self.children.is_empty()
  }
}
#[derive(Default)]
struct MountTable {
  catch_all: Option<Mount>,
  schemes: HashMap<String, Mount>,
  prefixes: HashMap<String, MountNode>,
}
impl MountTable {
  fn insert(&mut self, m: Mount) -> Result<(), String> {
    let p = m.prefix.as_str();
    if p.is_empty() {
      if let Some(e) = &self.catch_all {
        return Err(e.prefix.clone());
      }
      self.catch_all = Some(m);
      return Ok(());
    }
    if let Some(sc) = p.strip_suffix(':') {
      if let Some(e) = self.schemes.get(sc) {
        return Err(e.prefix.clone());
      }
      self.schemes.insert(sc.to_owned(), m);
      return Ok(());
    }
    let Some((sc, root_seg, tail)) = intercept::url_segments(p) else { return Err(p.to_owned()) };
    let node = intercept::trie_segs(root_seg, tail).fold(self.prefixes.entry(sc.to_owned()).or_default(), |n, s| n.children.entry(s.to_owned()).or_default());
    if let Some(e) = &node.mount {
      return Err(e.prefix.clone());
    }
    node.mount = Some(m);
    Ok(())
  }
  fn remove(&mut self, prefix: &str) {
    if prefix.is_empty() {
      self.catch_all = None;
    } else if let Some(sc) = prefix.strip_suffix(':') {
      self.schemes.remove(sc);
    } else if let Some((sc, root_seg, tail)) = intercept::url_segments(prefix)
      && let Some(root) = self.prefixes.get_mut(sc)
    {
      let segs: Vec<&str> = intercept::trie_segs(root_seg, tail).collect();
      if root.remove_path(&segs) {
        self.prefixes.remove(sc);
      }
    }
  }
  fn match_url_ref(&self, url: &Url) -> Option<&Mount> {
    let sc = url.scheme();
    if let Some(mut node) = self.prefixes.get(sc)
      && let Some((_, root_seg, tail)) = intercept::url_segments(url.as_str())
    {
      let mut best = node.mount.as_ref();
      for seg in intercept::trie_segs(root_seg, tail) {
        let Some(next) = node.children.get(seg) else { break };
        node = next;
        if node.mount.is_some() {
          best = node.mount.as_ref();
        }
      }
      if best.is_some() {
        return best;
      }
    }
    self.schemes.get(sc).or(self.catch_all.as_ref())
  }
  fn match_url(&self, url: &Url) -> Option<Mount> {
    self.match_url_ref(url).cloned()
  }
}
pub struct MountGuard {
  fs: Option<Fs>,
  prefix: String,
}
impl MountGuard {
  pub fn detach(mut self) {
    self.fs = None;
  }
}
impl Drop for MountGuard {
  fn drop(&mut self) {
    if let Some(fs) = self.fs.take() {
      write(&fs.inner.state).mounts.remove(&self.prefix);
      fs.reroute_watchers();
    }
  }
}
struct FsState {
  next_mount_id: u64,
  next_watcher_id: u64,
  mounts: MountTable,
  watchers: HashMap<u64, (Weak<Watcher>, Option<u64>)>,
}
struct FsInner {
  base_url: Option<Url>,
  state: RwLock<FsState>,
}
#[derive(Clone)]
pub struct Fs {
  inner: Arc<FsInner>,
  base_url: Option<Url>,
  policy: Option<Arc<FsPolicy>>,
}
impl Default for Fs {
  fn default() -> Self {
    Self::new()
  }
}
impl Service for Fs {
  const NAME: &'static str = "std:fs";
  type Metadata = FsIntercept;
  fn merge_intercept(&self, v: &[Self::Metadata]) -> Self::Metadata {
    v.iter().fold(FsIntercept::default(), |a, l| a.intersect(l))
  }
}
fn norm_base(mut url: Url) -> FsResult<Url> {
  ensure(is_hierarchical(&url), || inv_path(&url, format!("invalid base URL {url}")))?;
  strip_to_dir(&mut url);
  assert_location(&url).map(|()| url)
}
fn has_ver_stat(p: &dyn FsProvider) -> bool {
  p.capabilities().conditional.stat && p.supported_ops().stat
}
fn decode_utf8_strip_bom(bytes: Vec<u8>) -> String {
  match String::from_utf8(bytes) {
    Ok(mut t) => {
      if t.starts_with('\u{FEFF}') {
        t.drain(..3);
      }
      t
    }
    Err(e) => String::from_utf8_lossy(e.as_bytes()).trim_start_matches('\u{FEFF}').to_owned(),
  }
}
fn conf_root(policy: Option<&FsPolicy>, url: &Url, report_url: &Url, req: FsPermissionSet, op: &str) -> FsResult<Option<Arc<Path>>> {
  let Some(pol) = policy else { return Ok(None) };
  let deny = || denied(report_url, format!("policy denied {op}() for {report_url}"));
  #[cfg(not(target_arch = "wasm32"))]
  {
    pol.check_and_confinement_path(url, req).map_err(|()| deny())
  }
  #[cfg(target_arch = "wasm32")]
  {
    ensure(pol.permits(url, req), deny)?;
    Ok(None)
  }
}
fn append_resolved_suffix(mut base: Url, mut suf: Vec<String>, tr: bool) -> Url {
  if suf.is_empty() {
    if tr && is_hierarchical(&base) {
      ensure_trailing_slash(&mut base);
    }
    base
  } else {
    suf.reverse();
    append_encoded_segments(&base, &suf, tr)
  }
}
async fn canonicalize_for_policy(p: &dyn FsProvider, url: &Url, pol: &FsPolicy, req: FsPermissionSet, ctx: &OpContext) -> FsResult<Url> {
  if !p.supported_ops().realpath {
    return Ok(url.clone());
  }
  if let Some(res) = p.resolve_policy_url(url.clone(), ctx).await {
    return res;
  }
  let (tr, mut cur, mut suf) = (is_trailing_dir(url), url.clone(), Vec::new());
  loop {
    match p.realpath(cur.clone(), ctx).await {
      Ok(r) => return Ok(append_resolved_suffix(r.url, suf, tr)),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) && e.url.as_deref().is_none_or(|eu| pol.permits(eu, req)) => {
        let Some((par, leaf, _)) = split_parent_leaf(&cur) else { return Ok(append_resolved_suffix(cur, suf, tr)) };
        suf.push(leaf);
        cur = par;
      }
      Err(e) => return Err(e),
    }
  }
}
fn redact_err_any(policy: Option<&FsPolicy>, mut err: FsError, allowed: &[(&Url, FsPermissionSet)], op: &str) -> FsError {
  let Some(pol) = policy else { return err };
  let primary = allowed[0].0;
  if let Some(ref eu) = err.url
    && !allowed.iter().any(|&(_, req)| pol.permits(eu, req))
  {
    return denied(primary, format!("policy denied {op}()"));
  }
  if err.code == FsErrorCode::InterceptDenied {
    err.url = Some(Box::new(err.url.as_deref().and_then(|eu| allowed.iter().find(|&&(u, _)| u == eu).map(|&(u, _)| u)).unwrap_or(primary).clone()));
  }
  err
}
async fn resolve_policy_url_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
  let Some(pol) = policy.filter(|_| m.provider.supported_ops().realpath) else { return Ok(url.clone()) };
  let (p, map_err) = (m.provider.as_ref(), |e: FsError| redact_err_any(Some(pol), e, &[(url, req)], op));
  let c = if !follow_leaf
    && let Some((par, leaf, tr)) = split_parent_leaf(url)
    && pol.permits(&par, req)
  {
    let ctx = op_ctx(conf_root(Some(pol), &par, url, req, op)?);
    append_encoded_segments(&canonicalize_for_policy(p, &par, pol, req, &ctx).await.map_err(map_err)?, &[leaf], tr)
  } else {
    let ctx = op_ctx(conf_root(Some(pol), url, url, req, op)?);
    canonicalize_for_policy(p, url, pol, req, &ctx).await.map_err(map_err)?
  };
  ensure(pol.permits(&c, req), || denied(url, format!("policy denied {op}() for {url}")))?;
  Ok(c)
}
async fn resolve_target_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, fl: bool) -> FsResult<(Url, OpContext)> {
  if m.provider.capabilities().local_confinement
    && let Some(root) = conf_root(policy, url, url, req, op)?
  {
    return Ok((url.clone(), OpContext::from_arcs(Some(root), None)));
  }
  let c = resolve_policy_url_with(policy, m, url, req, op, fl).await?;
  Ok((c.clone(), op_ctx(conf_root(policy, &c, url, req, op)?)))
}
async fn check_ver(prov: &dyn FsProvider, pref: &str, dest: &Url, exp: Option<&str>, follow: bool, ctx: &OpContext) -> FsResult<()> {
  match exp {
    Some(exp) => match_version(dest, stat_opt(dest, prov, follow, ctx).await?.as_ref(), exp, pref),
    None => Ok(()),
  }
}

struct WalkFrame {
  url: Arc<Url>,
  canon: Option<Arc<Url>>,
  rel: String,
  depth: usize,
}
struct WalkState {
  fs: Fs,
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  stack: Vec<WalkFrame>,
  frame_dirs: Vec<WalkFrame>,
  cur: Option<WalkFrame>,
  pending: VecDeque<(String, EntryType)>,
  visited: HashSet<Url>,
  yielded: usize,
  init_root: Option<Url>,
  done: bool,
}
impl WalkState {
  fn is_excluded(&self, rel: &str, is_dir: bool) -> bool {
    self.exclude.as_ref().is_some_and(|ex| if is_dir { ex.is_match_dir(rel) } else { ex.is_match(rel) })
  }
  fn permits_read(&self, url: &Url) -> bool {
    self.fs.policy().is_none_or(|p| p.permits(url, FsPermissionSet::READ))
  }
  fn can_descend(&self, depth: usize) -> bool {
    self.opts.max_depth.is_none_or(|m| depth < m)
  }
  fn matches_entry(&self, rel: &str, depth: usize, is_dir: bool) -> bool {
    depth >= self.opts.min_depth && (!is_dir || self.opts.include_dirs) && self.matcher.as_ref().is_none_or(|m| m.is_match(rel))
  }
  fn visit_canon(&mut self, mut canon: Url) -> Option<Url> {
    ensure_trailing_slash(&mut canon);
    (self.permits_read(&canon) && self.visited.insert(canon.clone())).then_some(canon)
  }
  fn finish_dir(&mut self, url: Url, canon: Option<Url>, rel: String, depth: usize, descend: bool, yield_dir: bool) -> Option<WalkEntry> {
    if descend {
      let mut du = url.clone();
      ensure_trailing_slash(&mut du);
      self.frame_dirs.push(WalkFrame { url: Arc::new(du), canon: canon.map(Arc::new), rel: rel.clone(), depth: depth + 1 });
    }
    yield_dir.then_some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth })
  }
  async fn init_walk(&mut self, root_url: Url) -> FsResult<bool> {
    self.fs.check_policy(&root_url, FsPermissionSet::READ, "walk")?;
    if self.opts.max_depth == Some(0) {
      return Ok(false);
    }
    let canon = if self.opts.follow_symlinks { self.visit_canon(self.fs.realpath(&root_url).await?).map(Arc::new) } else { None };
    self.stack.push(WalkFrame { url: Arc::new(root_url), canon, rel: String::new(), depth: 1 });
    Ok(true)
  }
  async fn next_item(&mut self) -> Option<FsResult<WalkEntry>> {
    if self.done || self.opts.max_entries.is_some_and(|m| self.yielded >= m) {
      self.done = true;
      return None;
    }
    if let Some(root_url) = self.init_root.take() {
      match self.init_walk(root_url).await {
        Ok(true) => {}
        res => {
          self.done = true;
          return res.err().map(Err);
        }
      }
    }
    loop {
      if let Some((name, raw_type)) = self.pending.pop_front()
        && let Some(f) = self.cur.as_ref()
      {
        let rel: Cow<'_, str> = if f.rel.is_empty() { Cow::Borrowed(&name) } else { Cow::Owned(format!("{}/{name}", f.rel)) };
        let (is_dir, is_sym, depth) = (raw_type == EntryType::Directory, raw_type == EntryType::Symlink && self.opts.follow_symlinks, f.depth);
        if self.is_excluded(&rel, is_dir) {
          continue;
        }
        let descend = (is_dir || is_sym) && self.can_descend(depth);
        let can_yield = self.matches_entry(&rel, depth, is_dir);
        if !descend && !can_yield && !(is_dir && self.opts.follow_symlinks) {
          continue;
        }
        let (f_url, f_canon) = (Arc::clone(&f.url), f.canon.clone());
        let url = match join_child_url(&f_url, &name) {
          Ok(u) => u,
          Err(e) => return Some(Err(e)),
        };
        if !self.permits_read(&url) {
          continue;
        }
        let rel = rel.into_owned();
        let item = if is_dir {
          let canon_child = match f_canon.filter(|_| self.opts.follow_symlinks) {
            Some(bc) => match join_child_url(&bc, &name) {
              Ok(u) => match self.visit_canon(u) {
                Some(c) => Some(c),
                None => continue,
              },
              Err(e) => return Some(Err(e)),
            },
            None => None,
          };
          self.finish_dir(url, canon_child, rel, depth, descend, can_yield)
        } else if is_sym {
          let canon = match self.fs.realpath(&url).await {
            Ok(c) if self.permits_read(&c) => c,
            Ok(_) => continue,
            Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
            Err(e) if e.code == FsErrorCode::NotFound => {
              if can_yield {
                self.yielded += 1;
                return Some(Ok(WalkEntry { url, relative_path: rel, entry_type: EntryType::Symlink, depth }));
              }
              continue;
            }
            Err(e) => return Some(Err(e)),
          };
          let et = match self.fs.stat(&canon).await {
            Ok(st) => st.entry_type,
            Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
            Err(e) if e.code == FsErrorCode::NotFound => EntryType::Symlink,
            Err(e) => return Some(Err(e)),
          };
          if et == EntryType::Directory {
            let Some(c) = (!self.is_excluded(&rel, true)).then(|| self.visit_canon(canon)).flatten() else { continue };
            self.finish_dir(url, Some(c), rel, depth, descend, can_yield && self.opts.include_dirs)
          } else {
            can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: et, depth })
          }
        } else {
          can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: raw_type, depth })
        };
        if let Some(entry) = item {
          self.yielded += 1;
          return Some(Ok(entry));
        }
        continue;
      }
      self.cur = None;
      self.stack.extend(self.frame_dirs.drain(..).rev());
      let frame = self.stack.pop()?;
      if !self.permits_read(&frame.url) {
        continue;
      }
      let mut stream = match self.fs.readdir_stream(frame.url.as_ref()).await {
        Ok(s) => s,
        Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
        Err(e) => return Some(Err(e)),
      };
      let mut entries = Vec::new();
      while let Some(item) = stream.next().await {
        match item {
          Ok(e) => entries.push((e.name, e.entry_type)),
          Err(e) => return Some(Err(e)),
        }
      }
      entries.sort_by(|a, b| a.0.cmp(&b.0));
      (self.pending, self.cur) = (VecDeque::from(entries), Some(frame));
    }
  }
}

impl Fs {
  fn from_base(base_url: Option<Url>) -> Self {
    let st = FsState { next_mount_id: 1, next_watcher_id: 1, mounts: MountTable::default(), watchers: HashMap::new() };
    Self { inner: Arc::new(FsInner { base_url, state: RwLock::new(st) }), base_url: None, policy: None }
  }
  pub fn new() -> Self {
    Self::from_base(None)
  }
  pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
    Ok(Self::from_base(Some(norm_base(resolve_path(base, None)?)?)))
  }
  pub fn base_url(&self) -> Option<&Url> {
    self.base_url.as_ref().or(self.inner.base_url.as_ref())
  }
  pub fn policy(&self) -> Option<&FsPolicy> {
    self.policy.as_deref()
  }
  pub fn from_scoped(s: &Scoped<Fs>) -> FsResult<Fs> {
    s.inner().with_intercept(s.resolve_intercept())
  }
  fn match_mount(&self, url: &Url) -> Option<Mount> {
    read(&self.inner.state).mounts.match_url(url)
  }
  fn route(&self, url: &Url) -> FsResult<Mount> {
    self.match_mount(url).ok_or_else(|| fserr(FsErrorCode::NoProvider, url, format!("no provider for {url}")))
  }
  fn check_policy(&self, url: &Url, req: FsPermissionSet, op: &str) -> FsResult<()> {
    ensure(self.policy.as_ref().is_none_or(|p| p.permits(url, req)), || denied(url, format!("policy denied {op}() for {url}")))
  }
  fn route_op(&self, url: &Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, op: &str) -> FsResult<Mount> {
    self.check_policy(url, req, op)?;
    let mount = self.route(url)?;
    mount.require_op(chk, op, url)?;
    Ok(mount)
  }
  fn route_pair(&self, from: &Url, sp: FsPermissionSet, to: &Url, dp: FsPermissionSet, op: &str) -> FsResult<(Mount, Mount)> {
    self.check_policy(from, sp, op)?;
    self.check_policy(to, dp, op)?;
    Ok((self.route(from)?, self.route(to)?))
  }
  fn redact_err(&self, err: FsError, req: &Url, perm: FsPermissionSet, op: &str) -> FsError {
    redact_err_any(self.policy.as_deref(), err, &[(req, perm)], op)
  }
  pub fn resolve(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let u = resolve_path(p, self.base_url())?;
    assert_location(&u).map(|()| u)
  }
  pub fn file(&self, p: impl Into<PathInput>) -> FsResult<FileRef> {
    Ok(FileRef { fs: self.clone(), url: self.resolve(p)?, range: None })
  }
  pub async fn scope<F: FnOnce(Fs) -> Fut, Fut: Future<Output = T>, T>(&self, f: F) -> T {
    f(self.clone()).await
  }
  pub async fn read_bytes(&self, p: impl Into<PathInput>) -> FsResult<Vec<u8>> {
    collect_stream(self.read_stream(&self.resolve(p)?, None, None)?).await
  }
  pub async fn read_text(&self, p: impl Into<PathInput>) -> FsResult<String> {
    Ok(decode_utf8_strip_bom(self.read_bytes(p).await?))
  }
  pub async fn write_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.write_file_with(p, d, WriteOptions::default()).await
  }
  pub async fn write_file_with(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> {
    self.write_source(&self.resolve(p)?, d.into(), o).await
  }
  fn read_stream(&self, u: &Url, range: Option<(Option<i64>, Option<i64>)>, im: Option<String>) -> FsResult<ByteStream> {
    let open = self.open_read(u, range, im)?;
    Ok(Box::pin(stream::once(open).flat_map(|r| match r {
      Ok(rd) => rd.stream,
      Err(e) => Box::pin(stream::once(async move { Err(e) })),
    })))
  }
  async fn prep_confined(&self, url: &Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, name: &str, fl: bool) -> FsResult<(Mount, Url, OpContext)> {
    let m = self.route_op(url, req, chk, name)?;
    let (c, ctx) = resolve_target_with(self.policy.as_deref(), &m, url, req, name, fl).await?;
    Ok((m, c, ctx))
  }
  async fn run_op<T>(
    &self, p: impl Into<PathInput>, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, op: &str, fl: bool,
    f: impl for<'a> FnOnce(&'a dyn FsProvider, Url, &'a OpContext) -> BoxFuture<'a, FsResult<T>>,
  ) -> FsResult<T> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, req, chk, op, fl).await?;
    f(m.provider.as_ref(), c, &ctx).await.map_err(|e| self.redact_err(e, &u, req, op))
  }
  pub async fn set_permissions(&self, p: impl Into<PathInput>, mode: u32) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.set_permissions, "set_permissions", true, |p, c, ctx| p.set_permissions(c, mode, ctx)).await
  }
  pub async fn truncate(&self, p: impl Into<PathInput>, len: u64) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.truncate, "truncate", true, |p, c, ctx| p.truncate(c, len, ctx)).await
  }
  pub async fn set_times(&self, p: impl Into<PathInput>, times: FileTimes) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.set_times, "set_times", true, |p, c, ctx| p.set_times(c, times, ctx)).await
  }
  pub async fn mkdir(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.mkdir_with(p, MkdirOptions::default()).await
  }
  pub async fn mkdir_all(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.mkdir_with(p, MkdirOptions { recursive: true }).await
  }
  pub async fn mkdir_with(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true, |p, c, ctx| p.mkdir(c, opts.recursive, ctx)).await
  }
  pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
    let pu = self.resolve(prefix)?;
    ensure(is_hierarchical(&pu), || inv_path(&pu, format!("non-hierarchical {pu}")))?;
    let (parent, leaf) = if pu.path().ends_with('/') {
      (pu, String::new())
    } else {
      let (par, leaf, _) = split_parent_leaf(&pu).ok_or_else(|| inv_path(&pu, format!("missing parent for {pu}")))?;
      (par, leaf)
    };
    let (m, mut rp, _) = self.prep_confined(&parent, FsPermissionSet::WRITE, |o| o.mkdir, "mkdtemp", true).await?;
    ensure_trailing_slash(&mut rp);
    for attempt in 0..ATOMIC_TEMP_ATTEMPTS {
      let seg = format!("{leaf}{:012x}", next_temp_id());
      let cand_req = append_encoded_segments(&parent, std::slice::from_ref(&seg), true);
      self.check_policy(&cand_req, FsPermissionSet::WRITE, "mkdtemp")?;
      let cand = append_encoded_segments(&rp, std::slice::from_ref(&seg), true);
      let ctx = op_ctx(conf_root(self.policy.as_deref(), &cand, &cand_req, FsPermissionSet::WRITE, "mkdtemp")?);
      match m.provider.mkdir(cand.clone(), false, &ctx).await {
        Ok(()) => return Ok(cand),
        Err(e) if e.code == FsErrorCode::AlreadyExists && attempt + 1 < ATOMIC_TEMP_ATTEMPTS => {}
        Err(e) => return Err(self.redact_err(e, &cand_req, FsPermissionSet::WRITE, "mkdtemp")),
      }
    }
    unreachable!()
  }
  pub async fn remove(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.remove_with(p, RemoveOptions::default()).await
  }
  pub async fn remove_all(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.remove_with(p, RemoveOptions { recursive: true, force: false }).await
  }
  pub async fn remove_with(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
    match self.run_op(p, FsPermissionSet::WRITE, |o| o.remove, "remove", false, |p, c, ctx| p.remove(c, opts.recursive, ctx)).await {
      Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
      other => other,
    }
  }
  async fn lstat_dest(&self, dm: &Mount, url: &Url, op: &str) -> FsResult<Stats> {
    let canon = resolve_policy_url_with(self.policy.as_deref(), dm, url, FsPermissionSet::WRITE, op, false).await?;
    let root = conf_root(self.policy.as_deref(), &canon, url, FsPermissionSet::WRITE, op)?;
    dm.provider.stat(canon, false, &op_ctx(root)).await.map_err(|e| self.redact_err(e, url, FsPermissionSet::WRITE, op))
  }
  async fn target_is_absent(&self, m: &Mount, url: &Url, op: &str) -> bool {
    m.provider.supported_ops().stat && matches!(self.lstat_dest(m, url, op).await, Err(e) if e.code == FsErrorCode::NotFound)
  }
  async fn prep_pair(&self, src: (&Mount, &Url, FsPermissionSet), dst: (&Mount, &Url, FsPermissionSet), op: &str, fl: (bool, bool)) -> FsResult<(Url, Url, OpContext)> {
    let cf = resolve_policy_url_with(self.policy.as_deref(), src.0, src.1, src.2, op, fl.0).await?;
    let ct = resolve_policy_url_with(self.policy.as_deref(), dst.0, dst.1, dst.2, op, fl.1).await?;
    let ctx = OpContext::from_arcs(conf_root(self.policy.as_deref(), &cf, src.1, src.2, op)?, conf_root(self.policy.as_deref(), &ct, dst.1, dst.2, op)?);
    Ok((cf, ct, ctx))
  }
  async fn handle_copy_exist(&self, dm: &Mount, to: &Url, err: FsError, error_on_exist: bool) -> FsResult<u64> {
    if dm.provider.supported_ops().stat {
      match self.lstat_dest(dm, &strip_trailing_slash(to), "copy").await {
        Ok(st) if st.entry_type == EntryType::Directory => return Err(fserr(FsErrorCode::IsADirectory, to, "is a directory")),
        Err(se) if se.code == FsErrorCode::InterceptDenied => return Err(se),
        _ => {}
      }
    }
    if error_on_exist { Err(err) } else { Ok(0) }
  }
  async fn copy_single(&self, from: &Url, to: &Url, sm: &Mount, dm: &Mount, opts: CopyOptions) -> FsResult<u64> {
    if sm.id == dm.id && sm.provider.supported_ops().copy {
      let (cf, ct, ctx) = self.prep_pair((sm, from, FsPermissionSet::READ), (dm, to, FsPermissionSet::WRITE), "copy", (true, opts.force)).await?;
      match sm.provider.copy_with(cf, ct, opts, &ctx).await {
        Ok(n) => return Ok(n),
        Err(e) if !opts.force && e.code == FsErrorCode::NotSupported => {}
        Err(e) => return Err(redact_err_any(self.policy.as_deref(), e, &[(from, FsPermissionSet::READ), (to, FsPermissionSet::WRITE)], "copy")),
      }
    }
    let (sops, dops) = (sm.provider.supported_ops(), dm.provider.supported_ops());
    if opts.force
      && sops.read
      && dops.write
      && sops.stat
      && dops.stat
      && let Ok((sf, sctx)) = resolve_target_with(self.policy.as_deref(), sm, from, FsPermissionSet::READ, "copy", true).await
      && let Ok((dt, dctx)) = resolve_target_with(self.policy.as_deref(), dm, to, FsPermissionSet::WRITE, "copy", true).await
      && let Ok(sr) = sm.provider.resolve_and_stat(sf, true, &sctx).await
      && let Ok(dr) = dm.provider.resolve_and_stat(dt, true, &dctx).await
      && self.policy.as_deref().is_none_or(|pol| pol.permits(&sr.url, FsPermissionSet::READ) && pol.permits(&dr.url, FsPermissionSet::WRITE))
      && sr.stats.entry_type == EntryType::File
      && dr.stats.entry_type == EntryType::File
      && (sr.url == dr.url || matches!((sr.stats.dev, sr.stats.ino, dr.stats.dev, dr.stats.ino), (Some(sd), Some(si), Some(dd), Some(di)) if sd == dd && si == di))
    {
      return Ok(sr.stats.size);
    }
    let rd = self.open_read(from, None, None)?.await?;
    let use_exclusive = !opts.force && dm.provider.capabilities().exclusive;
    if !opts.force && !use_exclusive && dops.stat {
      match self.lstat_dest(dm, &strip_trailing_slash(to), "copy").await {
        Ok(st) if st.entry_type == EntryType::Directory => return Err(fserr(FsErrorCode::IsADirectory, to, "is a directory")),
        Ok(_) => return if opts.error_on_exist { Err(fserr(FsErrorCode::AlreadyExists, to, "already exists")) } else { Ok(0) },
        Err(e) if e.code == FsErrorCode::NotFound => {}
        Err(e) => return Err(e),
      }
    }
    let cleanup = self.target_is_absent(dm, to, "copy").await;
    let total = Arc::new(AtomicU64::new(0));
    let cnt = Arc::clone(&total);
    let counted: ByteStream = Box::pin(rd.stream.map(move |item| {
      if let Ok(ref c) = item {
        cnt.fetch_add(c.len() as u64, Ordering::Relaxed);
      }
      item
    }));
    let write_opts = WriteOptions { exclusive: use_exclusive, ..Default::default() };
    if let Err(err) = self.write_source(to, WriteSource::Stream(counted), write_opts).await {
      if !opts.force && err.code == FsErrorCode::AlreadyExists {
        return self.handle_copy_exist(dm, to, err, opts.error_on_exist).await;
      }
      if cleanup && !matches!(err.code, FsErrorCode::AlreadyExists | FsErrorCode::IsADirectory | FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied) {
        let _ = self.remove_with(to, RemoveOptions { recursive: false, force: true }).await;
      }
      return Err(err);
    }
    Ok(total.load(Ordering::Relaxed))
  }
  fn is_same_or_descendant(src_dir: &Url, dst: &Url) -> bool {
    let (mut s, mut d) = (src_dir.clone(), dst.clone());
    ensure_trailing_slash(&mut s);
    ensure_trailing_slash(&mut d);
    d.as_str().starts_with(s.as_str())
  }
  async fn resolve_for_containment(&self, url: &Url) -> Url {
    let (tr, mut cur, mut suf) = (is_trailing_dir(url), url.clone(), Vec::new());
    loop {
      match self.realpath(&cur).await {
        Ok(base) => return append_resolved_suffix(base, suf, tr),
        Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
          let Some((par, leaf, _)) = split_parent_leaf(&cur) else { return url.clone() };
          suf.push(leaf);
          cur = par;
        }
        Err(_) => return url.clone(),
      }
    }
  }
  pub async fn copy(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<u64> {
    self.copy_with(src, dest, CopyOptions::default()).await
  }
  pub async fn copy_with(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>, opts: CopyOptions) -> FsResult<u64> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let (sm, dm) = self.route_pair(&from, FsPermissionSet::READ, &to, FsPermissionSet::WRITE, "copy")?;
    if opts.recursive {
      if sm.provider.supported_ops().stat && self.lstat(&from).await?.entry_type == EntryType::Directory {
        ensure(!Self::is_same_or_descendant(&from, &to), || inv_path(&to, format!("cannot copy {from} into {to}")))?;
        if sm.id == dm.id && sm.provider.supported_ops().realpath {
          let (sc, dc) = (self.resolve_for_containment(&from).await, self.resolve_for_containment(&to).await);
          ensure(!Self::is_same_or_descendant(&sc, &dc), || inv_path(&to, format!("cannot copy {from} into {to}")))?;
        }
      }
      return self.copy_tree(from, to, opts).await;
    }
    self.copy_single(&from, &to, &sm, &dm, opts).await
  }
  pub async fn hard_link(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let src_perms = FsPermissionSet::READ | FsPermissionSet::WRITE;
    let (sm, dm) = self.route_pair(&from, src_perms, &to, FsPermissionSet::WRITE, "hard_link")?;
    ensure(sm.id == dm.id, || fserr(FsErrorCode::CrossesDevices, &from, format!("cross-mount hard_link {from} -> {to}")))?;
    sm.require_op(|o| o.hard_link, "hard_link", &from)?;
    let (cf, ct, ctx) = self.prep_pair((&sm, &from, src_perms), (&dm, &to, FsPermissionSet::WRITE), "hard_link", (false, false)).await?;
    sm.provider.hard_link(cf, ct, &ctx).await.map_err(|e| redact_err_any(self.policy.as_deref(), e, &[(&from, src_perms), (&to, FsPermissionSet::WRITE)], "hard_link"))
  }
  pub async fn symlink(&self, target: impl Into<String>, link: impl Into<PathInput>) -> FsResult<()> {
    let (target, u) = (target.into(), self.resolve(link)?);
    ensure(!target.is_empty(), || inv_path(&u, "empty symlink target"))?;
    let m = self.route_op(&u, FsPermissionSet::WRITE, |o| o.symlink, "symlink")?;
    let c = resolve_policy_url_with(self.policy.as_deref(), &m, &u, FsPermissionSet::WRITE, "symlink", false).await?;
    let ctx = op_ctx(conf_root(self.policy.as_deref(), &c, &u, FsPermissionSet::WRITE, "symlink")?);
    if self.policy.is_some() {
      let parent = split_parent_leaf(&c).map_or_else(|| c.clone(), |(p, _, _)| p);
      self.check_policy(&resolve_path(target.as_str(), Some(&parent))?, FsPermissionSet::READ, "symlink")?;
    }
    m.provider.symlink(target, c, &ctx).await.map_err(|e| self.redact_err(e, &u, FsPermissionSet::WRITE, "symlink"))
  }
  pub async fn read_link(&self, p: impl Into<PathInput>) -> FsResult<String> {
    self.run_op(p, FsPermissionSet::READ, |o| o.read_link, "read_link", false, |p, c, ctx| p.read_link(c, ctx)).await
  }
  async fn copy_tree(&self, from: Url, to: Url, opts: CopyOptions) -> FsResult<u64> {
    let (mut stack, mut total) = (vec![(from, to, 0usize)], 0u64);
    while let Some((src, dst, depth)) = stack.pop() {
      ensure(depth <= MAX_COPY_DEPTH, || inv_path(&src, format!("copy tree depth exceeds {MAX_COPY_DEPTH}")))?;
      let (sm, dm) = self.route_pair(&src, FsPermissionSet::READ, &dst, FsPermissionSet::WRITE, "copy")?;
      let et = if sm.provider.supported_ops().stat { self.lstat(&src).await?.entry_type } else { EntryType::File };
      match et {
        EntryType::Directory => {
          if opts.recursive && dm.provider.supported_ops().stat {
            match self.lstat_dest(&dm, &strip_trailing_slash(&dst), "copy").await {
              Ok(st) if st.entry_type == EntryType::Directory => {}
              Ok(_) => return Err(fserr(FsErrorCode::AlreadyExists, &dst, "already exists")),
              Err(e) if e.code == FsErrorCode::NotFound => match self.mkdir(&dst).await {
                Ok(()) => {}
                Err(me) if me.code == FsErrorCode::AlreadyExists => {
                  ensure(self.lstat_dest(&dm, &strip_trailing_slash(&dst), "copy").await?.entry_type == EntryType::Directory, || me)?;
                }
                Err(me) => return Err(me),
              },
              Err(e) => return Err(e),
            }
          } else {
            self.mkdir(&dst).await?;
          }
          let (mut sd, mut dd) = (src, dst);
          ensure_trailing_slash(&mut sd);
          ensure_trailing_slash(&mut dd);
          let mut entries = self.readdir_stream(&sd).await?;
          let mut children = Vec::new();
          while let Some(ent) = entries.next().await.transpose()? {
            children.push((join_child_url(&sd, &ent.name)?, join_child_url(&dd, &ent.name)?, depth + 1));
          }
          stack.extend(children.into_iter().rev());
        }
        EntryType::Symlink if sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink => {
          let target = self.read_link(&src).await?;
          match self.symlink(target.clone(), &dst).await {
            Ok(()) => {}
            Err(e) if e.code == FsErrorCode::AlreadyExists => {
              if dm.provider.supported_ops().stat && self.lstat_dest(&dm, &strip_trailing_slash(&dst), "copy").await?.entry_type == EntryType::Directory {
                return Err(fserr(FsErrorCode::IsADirectory, &dst, "is a directory"));
              }
              if opts.force {
                self.remove_with(&dst, RemoveOptions { recursive: false, force: false }).await?;
                self.symlink(target, &dst).await?;
              } else if opts.error_on_exist {
                return Err(e);
              }
            }
            Err(e) => return Err(e),
          }
        }
        _ => total += self.copy_single(&src, &dst, &sm, &dm, opts).await?,
      }
    }
    Ok(total)
  }
  pub async fn rename(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let (sm, dm) = self.route_pair(&from, FsPermissionSet::WRITE, &to, FsPermissionSet::WRITE, "rename")?;
    if sm.id != dm.id {
      self.check_policy(&from, FsPermissionSet::READ, "rename")?;
      let is_dir = sm.provider.supported_ops().stat && self.lstat(&from).await?.entry_type == EntryType::Directory;
      let cleanup = self.target_is_absent(&dm, &to, "rename").await;
      let res = async {
        self.copy_tree(from.clone(), to.clone(), CopyOptions::default()).await?;
        self.remove_with(&from, RemoveOptions { recursive: is_dir, force: false }).await
      }
      .await;
      if res.is_err() && cleanup {
        let _ = self.remove_with(&to, RemoveOptions { recursive: is_dir, force: true }).await;
      }
      return res;
    }
    sm.require_op(|o| o.rename, "rename", &from)?;
    let (cf, ct, ctx) = self.prep_pair((&sm, &from, FsPermissionSet::WRITE), (&sm, &to, FsPermissionSet::WRITE), "rename", (false, false)).await?;
    sm.provider.rename(cf, ct, &ctx).await.map_err(|e| redact_err_any(self.policy.as_deref(), e, &[(&from, FsPermissionSet::WRITE), (&to, FsPermissionSet::WRITE)], "rename"))
  }
  pub async fn stat(&self, p: impl Into<PathInput>) -> FsResult<Stats> {
    self.stat_with(p, StatOptions::default()).await
  }
  pub async fn lstat(&self, p: impl Into<PathInput>) -> FsResult<Stats> {
    self.stat_with(p, StatOptions { follow: false }).await
  }
  pub async fn stat_with(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    self.run_op(u, FsPermissionSet::READ, |o| o.stat, "stat", fl, |p, c, ctx| p.stat(c, opts.follow, ctx)).await
  }
  pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
    match self.stat(p).await {
      Ok(_) => Ok(true),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(false),
      Err(e) => Err(e),
    }
  }
  pub async fn readdir_stream(&self, p: impl Into<PathInput>) -> FsResult<DirEntryStream> {
    let mut dir_url = self.resolve(p)?;
    ensure(is_hierarchical(&dir_url), || inv_path(&dir_url, format!("non-hierarchical {dir_url}")))?;
    ensure_trailing_slash(&mut dir_url);
    self.run_op(dir_url, FsPermissionSet::READ, |o| o.readdir, "readdir", true, |p, c, ctx| p.readdir(c, ctx)).await
  }
  pub async fn readdir(&self, p: impl Into<PathInput>) -> FsResult<Vec<ReaddirEntry>> {
    let (mut st, mut out) = (self.readdir_stream(p).await?, Vec::new());
    while let Some(e) = st.next().await.transpose()? {
      out.push(ReaddirEntry { name: e.name, entry_type: e.entry_type });
    }
    Ok(out)
  }
  fn walk_stream(&self, root: PathInput, matcher: Option<GlobMatcher>, empty_glob: bool, mut opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    let build = || -> FsResult<Option<WalkState>> {
      let mut root_url = self.resolve(root)?;
      ensure(is_hierarchical(&root_url), || inv_path(&root_url, format!("non-hierarchical {root_url}")))?;
      ensure_trailing_slash(&mut root_url);
      let exclude = (!opts.exclude.is_empty()).then(|| GlobMatcher::try_new(&opts.exclude)).transpose()?;
      if empty_glob {
        self.check_policy(&root_url, FsPermissionSet::READ, "glob")?;
        return Ok(None);
      }
      if let Some(md) = matcher.as_ref().and_then(GlobMatcher::max_depth) {
        opts.max_depth = Some(opts.max_depth.map_or(md, |o| o.min(md)));
      }
      Ok(Some(WalkState {
        fs: self.clone(),
        opts,
        exclude,
        matcher,
        stack: Vec::new(),
        frame_dirs: Vec::new(),
        cur: None,
        pending: VecDeque::new(),
        visited: HashSet::new(),
        yielded: 0,
        init_root: Some(root_url),
        done: false,
      }))
    };
    match build() {
      Ok(Some(state)) => Box::pin(stream::unfold(state, |mut st| async move { st.next_item().await.map(|item| (item, st)) })),
      Ok(None) => Box::pin(stream::empty()),
      Err(e) => Box::pin(stream::once(async move { Err(e) })),
    }
  }
  pub fn walk(&self, root: impl Into<PathInput>) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_with(root, WalkOptions::default())
  }
  pub fn walk_with(&self, root: impl Into<PathInput>, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_stream(root.into(), None, false, opts)
  }
  pub fn glob<I: IntoIterator<Item = S>, S: AsRef<str>>(&self, root: impl Into<PathInput>, patterns: I) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.glob_with(root, patterns, WalkOptions::default())
  }
  pub fn glob_with<I: IntoIterator<Item = S>, S: AsRef<str>>(&self, root: impl Into<PathInput>, patterns: I, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    let mut it = patterns.into_iter().peekable();
    if it.peek().is_none() {
      self.walk_stream(root.into(), None, true, opts)
    } else {
      match GlobMatcher::try_new(it) {
        Ok(m) => self.walk_stream(root.into(), Some(m), false, opts),
        Err(e) => Box::pin(stream::once(async move { Err(e) })),
      }
    }
  }
  pub async fn realpath(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let u = self.resolve(p)?;
    self.check_policy(&u, FsPermissionSet::READ, "realpath")?;
    let m = self.route(&u)?;
    if !m.provider.supported_ops().realpath {
      return Ok(u);
    }
    let (c, ctx) = resolve_target_with(self.policy.as_deref(), &m, &u, FsPermissionSet::READ, "realpath", true).await?;
    let r = m.provider.realpath(c, &ctx).await.map_err(|e| self.redact_err(e, &u, FsPermissionSet::READ, "realpath"))?.url;
    self.check_policy(&r, FsPermissionSet::READ, "realpath").map(|()| r)
  }
  pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
    let base_url = intercept.base_url().map(|u| norm_base(u.clone())).transpose()?.or_else(|| self.base_url.clone());
    let merged = self.policy.as_ref().map_or(intercept.clone(), |e| e.intercept().intersect(&intercept));
    let policy = (!merged.is_unrestricted()).then(|| FsPolicy::compile(merged).map(Arc::new)).transpose()?;
    Ok(Self { inner: Arc::clone(&self.inner), base_url, policy })
  }
  pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
    ensure(self.policy.is_none(), || FsError::intercept_denied(None, format!("mount denied for {prefix}")))?;
    let key = normalize_prefix(prefix, false, "mount")?;
    {
      let mut st = write(&self.inner.state);
      let id = st.next_mount_id;
      st.mounts.insert(Mount { id, prefix: key.clone(), provider }).map_err(|o| FsError::new(FsErrorCode::AlreadyExists, None, format!("mount {key} overlaps {o}")))?;
      st.next_mount_id += 1;
    }
    self.reroute_watchers();
    Ok(MountGuard { fs: Some(self.clone()), prefix: key })
  }
  pub async fn resolve_and_stat(&self, p: impl Into<PathInput>) -> FsResult<ResolveAndStatResult> {
    self.resolve_and_stat_with(p, StatOptions::default()).await
  }
  pub async fn resolve_and_stat_with(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.stat, "resolve_and_stat", fl).await?;
    let res = m.provider.resolve_and_stat(c, fl, &ctx).await.map_err(|e| self.redact_err(e, &u, FsPermissionSet::READ, "resolve_and_stat"))?;
    self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat").map(|()| res)
  }
  pub async fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions) -> FsResult<Vec<FsResult<ResolveAndStatResult>>> {
    if urls.is_empty() {
      return Ok(Vec::new());
    }
    let mut runs: Vec<(Mount, Option<Arc<Path>>, usize, usize)> = Vec::new();
    {
      let st = read(&self.inner.state);
      for (idx, u) in urls.iter().enumerate() {
        assert_location(u)?;
        let root = conf_root(self.policy.as_deref(), u, u, FsPermissionSet::READ, "resolve_and_stat_batch")?;
        let m = st.mounts.match_url_ref(u).ok_or_else(|| fserr(FsErrorCode::NoProvider, u, format!("no provider for {u}")))?;
        m.require_op(|o| o.stat, "resolve_and_stat_batch", u)?;
        if let Some(last) = runs.last_mut()
          && last.0.id == m.id
          && last.1 == root
        {
          last.3 = idx + 1;
        } else {
          runs.push((m.clone(), root, idx, idx + 1));
        }
      }
    }
    let check = |item: Option<FsResult<ResolveAndStatResult>>, u: &Url| match item {
      Some(Ok(r)) => self.check_policy(&r.url, FsPermissionSet::READ, "resolve_and_stat_batch").map(|()| r),
      Some(Err(e)) => Err(self.redact_err(e, u, FsPermissionSet::READ, "resolve_and_stat_batch")),
      None => Err(fserr(FsErrorCode::Unknown, u, "provider returned short batch")),
    };
    let mut out = Vec::with_capacity(urls.len());
    for (m, root, start, end) in runs {
      let slice = &urls[start..end];
      if self.policy.is_some() && m.provider.supported_ops().realpath && root.is_none() {
        let (mut pre, mut dispatch) = (Vec::with_capacity(slice.len()), Vec::with_capacity(slice.len()));
        for u in slice {
          pre.push(resolve_policy_url_with(self.policy.as_deref(), &m, u, FsPermissionSet::READ, "resolve_and_stat_batch", opts.follow || is_trailing_dir(u)).await.map(|c| dispatch.push(c)));
        }
        let mut batch = if dispatch.is_empty() { Vec::new() } else { m.provider.resolve_and_stat_batch(&dispatch, opts, &op_ctx(root)).await }.into_iter();
        out.extend(slice.iter().zip(pre).map(|(u, p)| p.and_then(|()| check(batch.next(), u))));
      } else {
        let mut batch = m.provider.resolve_and_stat_batch(slice, opts, &op_ctx(root)).await.into_iter();
        out.extend(slice.iter().map(|u| check(batch.next(), u)));
      }
    }
    Ok(out)
  }
  fn open_read(&self, url: &Url, range: Option<(Option<i64>, Option<i64>)>, if_match: Option<String>) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
    let mount = self.route_op(url, FsPermissionSet::READ, |o| o.read, "read")?;
    let (ops, caps) = (mount.provider.supported_ops(), mount.provider.capabilities());
    let native = if_match.is_some() && caps.conditional.read;
    ensure(if_match.is_none() || native || has_ver_stat(mount.provider.as_ref()), || not_sup(url, "conditional read not supported"))?;
    let (req_url, policy) = (url.clone(), self.policy.clone());
    Ok(async move {
      let p = mount.provider.as_ref();
      let (url, ctx) = resolve_target_with(policy.as_deref(), &mount, &req_url, FsPermissionSet::READ, "read", true).await?;
      let st = if let Some(ref exp) = if_match
        && !native
      {
        let s = p.stat(url.clone(), true, &ctx).await.map_err(|e| redact_err_any(policy.as_deref(), e, &[(&req_url, FsPermissionSet::READ)], "read"))?;
        match_version(&url, Some(&s), exp, &mount.prefix)?;
        Some(s)
      } else {
        None
      };
      let (mut start, mut end) = range.unwrap_or((None, None));
      if caps.range != Some(RangeCapability::Signed) && (start.unwrap_or(0) < 0 || end.unwrap_or(0) < 0) {
        let s = match st {
          Some(s) => Some(s),
          None if ops.stat => p.stat(url.clone(), true, &ctx).await.ok(),
          None => None,
        };
        if let Some(sz) = s.filter(|s| s.entry_type == EntryType::File).map(|s| s.size) {
          let (a, b) = clamp_range(start, end, sz);
          (start, end) = (Some(a.min(i64::MAX as u64) as i64), Some(b.min(i64::MAX as u64) as i64));
        }
      }
      p.read(url, ReadOptions { start, end, if_match: if native { if_match } else { None } }, &ctx)
        .await
        .map_err(|e| redact_err_any(policy.as_deref(), e, &[(&req_url, FsPermissionSet::READ)], "read"))
    })
  }
  async fn write_source(&self, url: &Url, source: WriteSource, opts: WriteOptions) -> FsResult<WriteResult> {
    self.check_policy(url, FsPermissionSet::WRITE, "write")?;
    validate_write_opts(&opts, url)?;
    let mount = self.route(url)?;
    mount.require_op(|o| o.write, "write", url)?;
    let redact = |e| self.redact_err(e, url, FsPermissionSet::WRITE, "write");
    let (p, caps, ops) = (mount.provider.as_ref(), mount.provider.capabilities(), mount.provider.supported_ops());
    ensure(!opts.append || caps.append, || not_sup(url, "append not supported"))?;
    ensure(!opts.exclusive || caps.exclusive, || not_sup(url, "exclusive write not supported"))?;
    let staged = opts.atomic && !caps.atomic;
    ensure(!staged || (!opts.exclusive && caps.exclusive && ops.rename && ops.remove), || not_sup(url, "atomic write not supported"))?;
    let native = opts.if_match.is_some() && !staged && caps.conditional.write;
    ensure(opts.if_match.is_none() || native || has_ver_stat(p), || not_sup(url, "conditional write not supported"))?;
    let if_match = opts.if_match;
    let mut fwd = WriteOptions { atomic: opts.atomic && !staged, if_match: if native { if_match.clone() } else { None }, ..opts };
    let into_stream = |src: WriteSource| match src {
      WriteSource::Bytes(b) => bytes_stream(b),
      WriteSource::Stream(s) => s,
    };
    if !staged
      && caps.local_confinement
      && let Some(pol) = self.policy.as_deref()
    {
      let target = if opts.atomic {
        ensure(!is_dir_url(url), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
        temporary_url(url, None)?
      } else {
        url.clone()
      };
      if let Some(root) = conf_root(Some(pol), &target, url, FsPermissionSet::WRITE, "write")? {
        return p.write(url.clone(), into_stream(source), fwd, &OpContext::from_arcs(Some(root), None)).await.map_err(redact);
      }
    }
    let canon = resolve_policy_url_with(self.policy.as_deref(), &mount, url, FsPermissionSet::WRITE, "write", !opts.exclusive).await?;
    let canon_ctx = op_ctx(conf_root(self.policy.as_deref(), &canon, url, FsPermissionSet::WRITE, "write")?);
    if !staged && !(opts.exclusive && ops.realpath) {
      if if_match.is_some() && !native {
        check_ver(p, &mount.prefix, &canon, if_match.as_deref(), true, &canon_ctx).await.map_err(redact)?;
        ensure(!is_dir_url(&canon), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
      }
      return p.write(canon, into_stream(source), fwd, &canon_ctx).await.map_err(redact);
    }
    let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
    let (dest, stats) = resolve_write_target(&canon, &mount.prefix, p, &owns, staged, opts.exclusive, &canon_ctx)
      .await
      .map_err(|err| if err.code == FsErrorCode::NotFound && if_match.is_some() { fserr(FsErrorCode::VersionMismatch, url, format!("missing {url}")) } else { redact(err) })?;
    let dest_root = conf_root(self.policy.as_deref(), &dest, url, FsPermissionSet::WRITE, "write")?;
    if let Some(ref exp) = if_match {
      match_version(&dest, stats.as_ref(), exp, &mount.prefix)?;
    }
    ensure(!is_dir_url(&dest) && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Directory), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
    ensure(!(opts.exclusive && stats.is_some()), || fserr(FsErrorCode::AlreadyExists, &dest, "file exists"))?;
    let dest_ctx = op_ctx(dest_root.clone());
    if !staged {
      return p.write(dest, into_stream(source), fwd, &dest_ctx).await.map_err(redact);
    }
    validate_atomic_target(stats.as_ref(), url, &dest, opts.exclusive)?;
    (fwd.exclusive, fwd.mode) = (true, opts.mode.or_else(|| stats.as_ref().and_then(|s| s.mode)));
    let (mut src_opt, mut temp, mut temp_root) = (Some(source), None, None);
    for attempt in 0..ATOMIC_TEMP_ATTEMPTS {
      let cand = temporary_url(&dest, None)?;
      ensure(owns(&cand), || not_sup(url, "cannot stage in mount"))?;
      let tr = conf_root(self.policy.as_deref(), &cand, url, FsPermissionSet::WRITE, "write")?;
      let tr_ctx = op_ctx(tr.clone());
      let (stream, can_retry) = match src_opt.take() {
        Some(WriteSource::Bytes(b)) => {
          let s = bytes_stream(b.clone());
          src_opt = Some(WriteSource::Bytes(b));
          (s, true)
        }
        Some(WriteSource::Stream(s)) => (s, false),
        None => break,
      };
      match p.write(cand.clone(), stream, fwd.clone(), &tr_ctx).await {
        Ok(_) => {
          (temp, temp_root) = (Some(cand), tr);
          break;
        }
        Err(e) if e.code == FsErrorCode::AlreadyExists && can_retry && attempt + 1 < ATOMIC_TEMP_ATTEMPTS => {}
        Err(e) => {
          if e.code != FsErrorCode::AlreadyExists {
            let _ = p.remove(cand, false, &tr_ctx).await;
          }
          return Err(redact(e));
        }
      }
    }
    let temp = temp.ok_or_else(|| fserr(FsErrorCode::AlreadyExists, url, "failed to allocate temporary file"))?;
    let rename_ctx = OpContext::from_arcs(temp_root.clone(), dest_root);
    let commit: FsResult<WriteResult> = async {
      for r in 0..=ATOMIC_RENAME_RETRIES {
        check_ver(p, &mount.prefix, &dest, if_match.as_deref(), false, &dest_ctx).await?;
        match p.rename(temp.clone(), dest.clone(), &rename_ctx).await {
          Ok(()) => return Ok(WriteResult::default()),
          Err(e) if r < ATOMIC_RENAME_RETRIES && e.code == FsErrorCode::Busy => sleep_ms(rename_retry_delay_ms(r)).await,
          Err(e) => return Err(e),
        }
      }
      unreachable!()
    }
    .await;
    if commit.is_err() {
      let _ = p.remove(temp, false, &op_ctx(temp_root)).await;
    }
    commit.map_err(redact)
  }
  fn reroute_watchers(&self) {
    let (mut disp, mut conn) = (Vec::new(), Vec::new());
    {
      let FsState { mounts, watchers, .. } = &mut *write(&self.inner.state);
      watchers.retain(|_, (weak, mid)| {
        let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else { return false };
        let matched = mounts.match_url(w.url());
        if matched.as_ref().map(|m| m.id) != *mid {
          disp.extend(w.set_disposer(None));
          *mid = matched.as_ref().map(|m| m.id);
          if let Some(m) = matched {
            conn.push((w, m));
          }
        }
        true
      });
    }
    disp.into_iter().for_each(|d| d());
    for (w, m) in conn.into_iter().filter(|(w, _)| !w.is_closed()) {
      match m.require_op(|o| o.watch, "watch", w.url()).and_then(|()| m.provider.watch(Arc::clone(&w))) {
        Ok(d) => w.set_disposer(Some(d)).into_iter().for_each(|old| old()),
        Err(e) => w.emit_error(e),
      }
    }
  }
  fn prep_watch(&self, p: impl Into<PathInput>) -> FsResult<(Url, Mount)> {
    let url = self.resolve(p)?;
    let mount = self.route_op(&url, FsPermissionSet::WATCH, |o| o.watch, "watch")?;
    Ok((url, mount))
  }
  fn start_watcher(&self, mount: &Mount, mut url: Url, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let req_url = url.clone();
    if let Some(pol) = self.policy.as_deref()
      && mount.provider.supported_ops().realpath
    {
      let r = mount
        .provider
        .resolve_watch_url_with_policy(&url, Some(pol))
        .ok_or_else(|| denied(&req_url, "provider missing resolve_watch_url()"))?
        .map_err(|e| self.redact_err(e, &req_url, FsPermissionSet::WATCH, "watch"))?;
      ensure(pol.permits(&r, FsPermissionSet::WATCH), || denied(&req_url, format!("policy denied watch() for {req_url}")))?;
      url = r;
    }
    let w = Arc::new(Watcher::new(url, opts).with_policy(self.policy.clone()));
    let d = mount.provider.watch(Arc::clone(&w)).map_err(|e| self.redact_err(e, &req_url, FsPermissionSet::WATCH, "watch"))?;
    if let Some(old) = w.set_disposer(Some(d)) {
      old();
      return Ok(w);
    }
    let id = {
      let mut st = write(&self.inner.state);
      let id = st.next_watcher_id;
      st.next_watcher_id = id.wrapping_add(1);
      st.watchers.insert(id, (Arc::downgrade(&w), Some(mount.id)));
      id
    };
    let wi = Arc::downgrade(&self.inner);
    w.set_unregister(Some(Box::new(move || wi.upgrade().into_iter().for_each(|i| _ = write(&i.state).watchers.remove(&id))))).into_iter().for_each(|u| u());
    Ok(w)
  }
  pub fn watch(&self, p: impl Into<PathInput>) -> FsResult<Arc<Watcher>> {
    self.watch_with(p, WatchOptions::default())
  }
  pub fn watch_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    self.start_watcher(&mount, url, opts)
  }
  pub async fn watch_async_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    return {
      let (fs, url_err) = (self.clone(), url.clone());
      tokio::task::spawn_blocking(move || fs.start_watcher(&mount, url, opts)).await.map_err(|e| fserr(FsErrorCode::Unknown, &url_err, format!("watch setup task failed: {e}")))?
    };
    #[cfg(any(target_arch = "wasm32", not(feature = "local")))]
    self.start_watcher(&mount, url, opts)
  }
}

#[cfg(feature = "memory")]
pub mod memory {
  //! Pure-Rust in-memory virtual filesystem provider for Cordis.

  use crate::{
    BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsProvider, FsResult,
    MAX_LINKS, OpContext, RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteOptions, WriteResult,
    append_encoded_segments, bytes_stream, clamp_range, collect_stream, ensure, ensure_trailing_slash, fserr, now_millis, path_prefix_match, percent_decode_segment, resolve_path,
  };
  use cordis_core::lock::{read, write};
  use futures_util::stream;
  use serde::{Deserialize, Serialize};
  use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, RwLock, Weak},
  };
  use url::Url;

  const FOLLOW: (bool, bool, bool) = (true, false, false);
  const NO_FOLLOW: (bool, bool, bool) = (false, false, false);
  const FOLLOW_MISS: (bool, bool, bool) = (true, true, false);
  const NO_FOLLOW_MISS: (bool, bool, bool) = (false, true, false);
  const DEEP: (bool, bool, bool) = (true, true, true);

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum MemoryTree {
    File(Vec<u8>),
    Dir(BTreeMap<String, MemoryTree>),
  }
  impl MemoryTree {
    pub fn text(s: impl Into<String>) -> Self {
      Self::File(s.into().into_bytes())
    }
    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
      Self::File(b.into())
    }
    pub fn dir<I: IntoIterator<Item = (K, MemoryTree)>, K: Into<String>>(e: I) -> Self {
      Self::Dir(e.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }
  }

  fn ready_fut<'a, T: Send + 'a>(res: FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
    Box::pin(std::future::ready(res))
  }
  fn err(code: FsErrorCode, u: &Url) -> FsError {
    fserr(code, u, code.to_string())
  }
  type Notes = Vec<(Arc<Watcher>, WatchEvent)>;

  enum EntryKind {
    Dir,
    File { data: Vec<u8>, version: String },
    Symlink(String),
  }
  struct Entry {
    kind: EntryKind,
    mtime: i64,
    mode: u32,
  }
  impl Entry {
    fn dir(mtime: i64) -> Self {
      Self { kind: EntryKind::Dir, mtime, mode: 0o755 }
    }
    fn file(data: Vec<u8>, mtime: i64, mode: u32, version: String) -> Self {
      Self { kind: EntryKind::File { data, version }, mtime, mode }
    }
    fn is_dir(&self) -> bool {
      matches!(self.kind, EntryKind::Dir)
    }
    fn entry_type(&self) -> EntryType {
      match &self.kind {
        EntryKind::Dir => EntryType::Directory,
        EntryKind::File { .. } => EntryType::File,
        EntryKind::Symlink(_) => EntryType::Symlink,
      }
    }
    fn stats(&self) -> Stats {
      match &self.kind {
        EntryKind::File { data, version } => {
          Stats { entry_type: EntryType::File, size: data.len() as u64, mtime_ms: self.mtime, mode: Some(self.mode), version: Some(version.clone()), dev: None, ino: None }
        }
        _ => Stats { entry_type: self.entry_type(), size: 0, mtime_ms: self.mtime, mode: Some(self.mode), version: None, dev: None, ino: None },
      }
    }
  }

  struct Sub {
    id: u64,
    prefix: String,
    watcher: Weak<Watcher>,
    filter: Option<CompiledWatchFilter>,
  }
  struct Loc {
    root: String,
    segs: Vec<String>,
    trail: bool,
    url: Url,
  }
  impl Loc {
    fn key(&self) -> String {
      self.segs.join("/")
    }
    fn ev_url(&self, key: &str, is_dir: bool) -> Url {
      if !is_dir && key == self.key() { self.url.clone() } else { key_to_url(&self.root, key, is_dir).unwrap_or_else(|_| self.url.clone()) }
    }
    fn check_file(&self, has_im: bool) -> FsResult<()> {
      ensure(!self.trail && !self.segs.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &self.url, "is a directory"))
    }
  }

  #[derive(Default)]
  struct State {
    roots: HashMap<String, HashMap<String, Entry>>,
    next_ver: u64,
    next_sub: u64,
    subs: HashMap<String, Vec<Sub>>,
  }
  impl State {
    fn next_version(&mut self) -> String {
      self.next_ver += 1;
      format!("v{}", self.next_ver)
    }
    fn root_mut(&mut self, root: &str, now: i64) -> &mut HashMap<String, Entry> {
      let map = self.roots.entry(root.to_owned()).or_default();
      map.entry(String::new()).or_insert_with(|| Entry::dir(now));
      map
    }
    fn touch_parent(map: &mut HashMap<String, Entry>, key: &str, now: i64) {
      let parent = key.rsplit_once('/').map_or("", |(p, _)| p);
      if let Some(p) = map.get_mut(parent) {
        p.mtime = now;
      }
    }
    fn has_children(map: &HashMap<String, Entry>, key: &str) -> bool {
      if key.is_empty() {
        return map.keys().any(|k| !k.is_empty());
      }
      let pre = format!("{key}/");
      map.keys().any(|k| k.starts_with(&pre))
    }
    fn resolve(&self, root: &str, segs: &[String], url: &Url, (follow_leaf, allow_miss, deep_miss): (bool, bool, bool)) -> FsResult<(String, bool)> {
      let Some(map) = self.roots.get(root) else {
        if segs.is_empty() {
          return Ok((String::new(), false));
        }
        return if deep_miss || (allow_miss && segs.len() == 1) { Ok((segs.join("/"), false)) } else { Err(err(FsErrorCode::NotFound, url)) };
      };
      if segs.is_empty() {
        return Ok((String::new(), map.contains_key("")));
      }
      let mut cur: Vec<String> = Vec::with_capacity(segs.len());
      let mut queue: VecDeque<String> = segs.iter().cloned().collect();
      let mut links = 0usize;
      while let Some(seg) = queue.pop_front() {
        let is_last = queue.is_empty();
        if seg == ".." {
          cur.pop();
          continue;
        }
        let cand = if cur.is_empty() { seg.clone() } else { format!("{}/{seg}", cur.join("/")) };
        match map.get(&cand) {
          Some(Entry { kind: EntryKind::Symlink(target), .. }) if !is_last || follow_leaf => {
            ensure(links < MAX_LINKS, || FsError::invalid_path(Some(url.clone()), "too many symlinks"))?;
            links += 1;
            if target.starts_with('/') {
              cur.clear();
            }
            for p in target.split('/').filter(|s| !s.is_empty() && *s != ".").rev() {
              queue.push_front(p.to_owned());
            }
          }
          Some(e) if !is_last && !e.is_dir() => return Err(err(FsErrorCode::NotADirectory, url)),
          Some(_) => cur.push(seg),
          None if is_last && allow_miss => {
            cur.push(seg);
            return Ok((cur.join("/"), false));
          }
          None if deep_miss => {
            cur.push(seg);
            for r in queue {
              if r == ".." {
                cur.pop();
              } else {
                cur.push(r);
              }
            }
            return Ok((cur.join("/"), false));
          }
          None => return Err(err(FsErrorCode::NotFound, url)),
        }
      }
      let key = cur.join("/");
      Ok((key.clone(), map.contains_key(&key)))
    }
  }

  fn key_to_url(root: &str, key: &str, trail: bool) -> FsResult<Url> {
    let mut u = Url::parse(root).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
    if !key.is_empty() {
      let segs: Vec<String> = key.split('/').map(str::to_owned).collect();
      u = append_encoded_segments(&u, &segs, trail);
    } else if trail {
      ensure_trailing_slash(&mut u);
    }
    Ok(u)
  }
  fn locate(url: Url) -> FsResult<Loc> {
    let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
    let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
    for raw in path.split('/').filter(|s| !s.is_empty()) {
      let dec = percent_decode_segment(raw, &url)?;
      ensure(!matches!(dec.as_str(), "." | "..") && !dec.contains('/'), || FsError::invalid_path(Some(url.clone()), "dot or slash segment disallowed"))?;
      segs.push(dec);
    }
    Ok(Loc { root, segs, trail, url })
  }
  fn notify(st: &mut State, root: &str, key: &str, url: &Url, kind: WatchEventKind) -> Notes {
    let Some(subs) = st.subs.get_mut(root) else { return Vec::new() };
    let mut out = Vec::new();
    subs.retain(|sub| {
      let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else { return false };
      if path_prefix_match(&sub.prefix, key) {
        let rel = if sub.prefix.is_empty() {
          key
        } else if key == sub.prefix {
          ""
        } else {
          &key[sub.prefix.len() + 1..]
        };
        if rel.is_empty() || sub.filter.as_ref().is_none_or(|f| f.matches(rel, kind.is_dir())) {
          out.push((w, WatchEvent { url: url.clone(), kind }));
        }
      }
      true
    });
    if subs.is_empty() {
      st.subs.remove(root);
    }
    out
  }

  #[derive(Default)]
  pub struct MemoryFs {
    state: Arc<RwLock<State>>,
  }
  impl MemoryFs {
    pub const FULL_CAPABILITIES: Capabilities = Capabilities {
      range: Some(RangeCapability::Signed),
      atomic: true,
      exclusive: true,
      conditional: ConditionalCapabilities { stat: true, read: true, write: true },
      append: true,
      local_confinement: false,
    };
    pub fn new() -> Self {
      Self::default()
    }
    pub fn populate(&self, mount_prefix: &str, tree: &BTreeMap<String, MemoryTree>) -> FsResult<()> {
      let base = if mount_prefix.is_empty() {
        Url::parse("memory:///").map_err(|e| FsError::invalid_path(None, e.to_string()))?
      } else if let Some(sc) = mount_prefix.strip_suffix(':') {
        Url::parse(&format!("{sc}:///")).map_err(|e| FsError::invalid_path(None, e.to_string()))?
      } else {
        let mut u = Url::parse(mount_prefix).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
        crate::assert_location(&u)?;
        ensure_trailing_slash(&mut u);
        u
      };
      fn visit(st: &mut State, now: i64, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
        for (k, v) in tree {
          let url = if crate::is_url(k) {
            let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
            crate::assert_location(&u)?;
            u
          } else {
            resolve_path(k.as_str(), Some(base))?
          };
          let loc = locate(url)?;
          let is_file = matches!(v, MemoryTree::File(_));
          {
            let map = st.root_mut(&loc.root, now);
            for i in 1..loc.segs.len() + usize::from(!is_file) {
              let dir_key = loc.segs[..i].join("/");
              match map.get(&dir_key) {
                Some(e) if e.is_dir() => {}
                Some(_) => return Err(err(FsErrorCode::NotADirectory, &loc.url)),
                None => {
                  State::touch_parent(map, &dir_key, now);
                  map.insert(dir_key, Entry::dir(now));
                }
              }
            }
          }
          match v {
            MemoryTree::File(data) => {
              loc.check_file(false)?;
              let key = loc.key();
              if st.roots.get(&loc.root).and_then(|m| m.get(&key)).is_some_and(Entry::is_dir) {
                return Err(err(FsErrorCode::IsADirectory, &loc.url));
              }
              let ver = st.next_version();
              let map = st.root_mut(&loc.root, now);
              State::touch_parent(map, &key, now);
              map.insert(key, Entry::file(data.clone(), now, 0o644, ver));
            }
            MemoryTree::Dir(children) => {
              let mut sub = loc.url;
              ensure_trailing_slash(&mut sub);
              visit(st, now, children, &sub)?;
            }
          }
        }
        Ok(())
      }
      visit(&mut write(&self.state), now_millis(), tree, &base)
    }
    fn with_write<T>(&self, f: impl FnOnce(&mut State) -> FsResult<(T, Notes)>) -> FsResult<T> {
      let (val, notes) = f(&mut write(&self.state))?;
      notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
      Ok(val)
    }
    fn read_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &State) -> FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
      ready_fut(locate(url).and_then(|loc| f(loc, &read(&self.state))))
    }
    fn write_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &mut State) -> FsResult<(T, Notes)>) -> BoxFuture<'a, FsResult<T>> {
      ready_fut(locate(url).and_then(|loc| self.with_write(|st| f(loc, st))))
    }
    fn mutate_meta(&self, url: Url, f: impl FnOnce(&mut i64, &mut u32)) -> FsResult<()> {
      let loc = locate(url)?;
      self.with_write(|st| {
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
        ensure(exists, || err(FsErrorCode::NotFound, &loc.url))?;
        let is_dir = st.roots[&loc.root][&key].is_dir();
        ensure(!(loc.trail && !is_dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
        let ver = (!is_dir).then(|| st.next_version());
        if let Some(entry) = st.roots.get_mut(&loc.root).and_then(|m| m.get_mut(&key)) {
          f(&mut entry.mtime, &mut entry.mode);
          if let (EntryKind::File { version, .. }, Some(v)) = (&mut entry.kind, ver) {
            *version = v;
          }
        }
        let notes = if is_dir { Vec::new() } else { notify(st, &loc.root, &key, &loc.ev_url(&key, false), WatchEventKind::Modify) };
        Ok(((), notes))
      })
    }
  }

  impl FsProvider for MemoryFs {
    fn capabilities(&self) -> Capabilities {
      Self::FULL_CAPABILITIES
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { hard_link: false, ..SupportedOps::ALL }
    }
    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      Some(locate(url.clone()).and_then(|loc| {
        let st = read(&self.state);
        let (key, _) = st.resolve(&loc.root, &loc.segs, &loc.url, DEEP)?;
        key_to_url(&loc.root, &key, loc.trail)
      }))
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.read_op(url, |loc, st| {
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW_MISS)?;
        ensure(!(loc.trail && !key.is_empty() && exists && !st.roots[&loc.root][&key].is_dir()), || err(FsErrorCode::NotADirectory, &loc.url))?;
        Ok(RealpathResult { url: key_to_url(&loc.root, &key, loc.trail)? })
      })
    }
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
      let (loc, filter) = (locate(watcher.url().clone())?, watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?);
      let (prefix, root, state) = (loc.key(), loc.root, Arc::clone(&self.state));
      let id = {
        let mut st = write(&self.state);
        let id = st.next_sub;
        st.next_sub += 1;
        st.subs.entry(root.clone()).or_default().push(Sub { id, prefix, watcher: Arc::downgrade(&watcher), filter });
        id
      };
      watcher.emit_ready();
      Ok(Box::new(move || {
        let mut st = write(&state);
        if let Some(v) = st.subs.get_mut(&root) {
          v.retain(|s| s.id != id);
          if v.is_empty() {
            st.subs.remove(&root);
          }
        }
      }))
    }
    fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.read_op(url, |loc, st| {
        let has_im = opts.if_match.is_some();
        loc.check_file(has_im)?;
        let (key, exists) = st
          .resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)
          .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
        let entry = exists
          .then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key)))
          .flatten()
          .ok_or_else(|| fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound }, &loc.url, "not found"))?;
        let EntryKind::File { data, version } = &entry.kind else {
          return Err(fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"));
        };
        ensure(opts.if_match.as_ref().is_none_or(|exp| version == exp), || fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch"))?;
        let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
        Ok(ReadResult { stream: bytes_stream(data[from as usize..to as usize].to_vec()), version: Some(version.clone()) })
      })
    }
    fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      Box::pin(async move {
        let (loc, has_im) = (locate(url)?, opts.if_match.is_some());
        loc.check_file(has_im)?;
        let incoming = collect_stream(body).await?;
        self.with_write(|st| {
          let now = now_millis();
          st.root_mut(&loc.root, now);
          let (key, exists) = st
            .resolve(&loc.root, &loc.segs, &loc.url, if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS })
            .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
          ensure(!key.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"))?;
          let prev = exists.then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key))).flatten();
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev, Some(Entry { kind: EntryKind::File { version, .. }, .. }) if version == exp)), || {
            fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch")
          })?;
          ensure(!(opts.exclusive && prev.is_some()), || err(FsErrorCode::AlreadyExists, &loc.url))?;
          ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &loc.url))?;
          let mode = opts.mode.or_else(|| prev.map(|p| p.mode)).unwrap_or(0o644) & 0o7777;
          let created = prev.is_none();
          let ver = st.next_version();
          let map = st.root_mut(&loc.root, now);
          if opts.append
            && let Some(Entry { kind: EntryKind::File { data, version }, mtime, mode: em }) = map.get_mut(&key)
          {
            data.extend_from_slice(&incoming);
            (*mtime, *em, *version) = (now, mode, ver.clone());
          } else {
            State::touch_parent(map, &key, now);
            map.insert(key.clone(), Entry::file(incoming, now, mode, ver.clone()));
          }
          let ev_u = loc.ev_url(&key, false);
          let notes = notify(st, &loc.root, &key, &ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify });
          Ok((WriteResult { version: Some(ver) }, notes))
        })
      })
    }
    fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      self.copy_with(src, dest, CopyOptions::default(), ctx)
    }
    fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      self.write_op(src, |sl, st| {
        let dl = locate(dest)?;
        sl.check_file(false)?;
        dl.check_file(false)?;
        let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, FOLLOW)?;
        let Entry { kind: EntryKind::File { data, .. }, mode, .. } = s_ok.then(|| st.roots.get(&sl.root).and_then(|m| m.get(&s_key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?
        else {
          return Err(err(FsErrorCode::IsADirectory, &sl.url));
        };
        let (data, mode, len) = (data.clone(), *mode, data.len() as u64);
        let now = now_millis();
        st.root_mut(&dl.root, now);
        let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, if opts.force { FOLLOW_MISS } else { NO_FOLLOW_MISS })?;
        ensure(!d_key.is_empty(), || err(FsErrorCode::IsADirectory, &dl.url))?;
        let prev = d_ok.then(|| st.roots.get(&dl.root).and_then(|m| m.get(&d_key))).flatten();
        ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &dl.url))?;
        if !opts.force && prev.is_some() {
          return if opts.error_on_exist { Err(err(FsErrorCode::AlreadyExists, &dl.url)) } else { Ok((0, Vec::new())) };
        }
        if opts.force && sl.root == dl.root && s_key == d_key {
          return Ok((len, Vec::new()));
        }
        let created = prev.is_none();
        let ver = st.next_version();
        let map = st.root_mut(&dl.root, now);
        State::touch_parent(map, &d_key, now);
        map.insert(d_key.clone(), Entry::file(data, now, mode, ver));
        let ev_u = dl.ev_url(&d_key, false);
        Ok((len, notify(st, &dl.root, &d_key, &ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
      })
    }
    fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(link, |loc, st| {
        loc.check_file(false)?;
        ensure(!target.is_empty(), || FsError::invalid_path(Some(loc.url.clone()), "invalid symlink target"))?;
        let now = now_millis();
        st.root_mut(&loc.root, now);
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
        ensure(!key.is_empty(), || err(FsErrorCode::IsADirectory, &loc.url))?;
        ensure(!exists, || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let map = st.root_mut(&loc.root, now);
        State::touch_parent(map, &key, now);
        map.insert(key.clone(), Entry { kind: EntryKind::Symlink(target), mtime: now, mode: 0o777 });
        Ok(((), notify(st, &loc.root, &key, &loc.url, WatchEventKind::Create)))
      })
    }
    fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      self.read_op(url, |loc, st| {
        ensure(!loc.trail, || err(FsErrorCode::NotADirectory, &loc.url))?;
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
        let entry = exists.then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        match &entry.kind {
          EntryKind::Symlink(t) => Ok(t.clone()),
          _ => Err(FsError::invalid_path(Some(loc.url.clone()), "not a symlink")),
        }
      })
    }
    fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, |_, m| *m = mode & 0o7777))
    }
    fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        loc.check_file(false)?;
        let new_len = usize::try_from(len).map_err(|_| fserr(FsErrorCode::Unknown, &loc.url, "truncate length overflow"))?;
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
        ensure(exists, || err(FsErrorCode::NotFound, &loc.url))?;
        ensure(matches!(st.roots[&loc.root][&key].kind, EntryKind::File { .. }), || err(FsErrorCode::IsADirectory, &loc.url))?;
        let (now, ver) = (now_millis(), st.next_version());
        if let Some(Entry { kind: EntryKind::File { data, version }, mtime, .. }) = st.roots.get_mut(&loc.root).and_then(|m| m.get_mut(&key)) {
          data.resize(new_len, 0);
          (*mtime, *version) = (now, ver);
        }
        let ev_u = loc.ev_url(&key, false);
        Ok(((), notify(st, &loc.root, &key, &ev_u, WatchEventKind::Modify)))
      })
    }
    fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, |mt, _| times.modified_ms.into_iter().for_each(|m| *mt = m)))
    }
    fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(src, |sl, st| {
        let dl = locate(dest)?;
        ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
        ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
        let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW)?;
        let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS)?;
        ensure(!s_key.is_empty() && !d_key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
        let map = st.roots.get(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
        let src_dir = s_ok.then(|| map.get(&s_key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?.is_dir();
        ensure(!((sl.trail || dl.trail) && !src_dir), || err(FsErrorCode::NotADirectory, if sl.trail { &sl.url } else { &dl.url }))?;
        if s_key == d_key {
          return Ok(((), Vec::new()));
        }
        let s_pre = format!("{s_key}/");
        ensure(!d_key.starts_with(&s_pre), || FsError::invalid_path(Some(dl.url.clone()), "cannot rename into self"))?;
        if let Some(dn) = d_ok.then(|| map.get(&d_key)).flatten() {
          ensure(dn.is_dir() == src_dir, || fserr(if dn.is_dir() { FsErrorCode::IsADirectory } else { FsErrorCode::NotADirectory }, &dl.url, "type mismatch"))?;
          ensure(!(dn.is_dir() && State::has_children(map, &d_key)), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
        }
        let now = now_millis();
        let map = st.roots.get_mut(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
        map.remove(&d_key);
        let keys: Vec<String> = if src_dir { map.keys().filter(|k| *k == &s_key || k.starts_with(&s_pre)).cloned().collect() } else { vec![s_key.clone()] };
        let mut moved = Vec::with_capacity(keys.len());
        for old_k in keys {
          if let Some(entry) = map.remove(&old_k) {
            let new_k = if old_k == s_key { d_key.clone() } else { format!("{d_key}{}", &old_k[s_key.len()..]) };
            moved.push((old_k, new_k.clone(), entry.is_dir()));
            map.insert(new_k, entry);
          }
        }
        State::touch_parent(map, &s_key, now);
        State::touch_parent(map, &d_key, now);
        let mut notes = Vec::new();
        for (old_k, _, is_d) in &moved {
          let u = sl.ev_url(old_k, *is_d);
          notes.extend(notify(st, &sl.root, old_k, &u, if *is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
        }
        for (_, new_k, is_d) in &moved {
          let u = dl.ev_url(new_k, *is_d);
          let kind = if *is_d {
            WatchEventKind::CreateDir
          } else if d_ok && !src_dir {
            WatchEventKind::Modify
          } else {
            WatchEventKind::Create
          };
          notes.extend(notify(st, &dl.root, new_k, &u, kind));
        }
        Ok(((), notes))
      })
    }
    fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
        ensure(!key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
        let map = st.roots.get(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        let dir = exists.then(|| map.get(&key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.is_dir();
        ensure(!(loc.trail && !dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
        ensure(!(dir && !recursive && State::has_children(map, &key)), || fserr(FsErrorCode::DirectoryNotEmpty, &loc.url, "dir not empty"))?;
        let pre = format!("{key}/");
        let now = now_millis();
        let map = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        let mut keys: Vec<String> = if dir && recursive { map.keys().filter(|k| *k == &key || k.starts_with(&pre)).cloned().collect() } else { vec![key.clone()] };
        keys.sort_by_key(|a| std::cmp::Reverse(a.len()));
        let mut removed = Vec::with_capacity(keys.len());
        for k in keys {
          if let Some(e) = map.remove(&k) {
            removed.push((k, e.is_dir()));
          }
        }
        State::touch_parent(map, &key, now);
        let mut notes = Vec::new();
        for (k, is_d) in removed {
          let u = loc.ev_url(&k, is_d);
          notes.extend(notify(st, &loc.root, &k, &u, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
        }
        Ok(((), notes))
      })
    }
    fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.read_op(url, |loc, st| {
        if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
          return Ok(Stats { entry_type: EntryType::Directory, size: 0, mtime_ms: now_millis(), mode: Some(0o755), version: None, dev: None, ino: None });
        }
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, if follow || loc.trail { FOLLOW } else { NO_FOLLOW })?;
        let entry = exists.then(|| st.roots.get(&loc.root).and_then(|m| m.get(&key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        ensure(!(loc.trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, &loc.url))?;
        Ok(entry.stats())
      })
    }
    fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.read_op(url, |loc, st| {
        if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
          return Ok(Box::pin(stream::empty()) as DirEntryStream);
        }
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
        let map = st.roots.get(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        ensure(exists && map.get(&key).is_some_and(Entry::is_dir), || err(if exists { FsErrorCode::NotADirectory } else { FsErrorCode::NotFound }, &loc.url))?;
        let pre = if key.is_empty() { String::new() } else { format!("{key}/") };
        let entries: Vec<_> = map
          .iter()
          .filter_map(|(k, e)| {
            let rest = if pre.is_empty() { (!k.is_empty()).then_some(k.as_str())? } else { k.strip_prefix(&pre)? };
            (!rest.contains('/')).then(|| Ok(DirEntry { name: rest.to_owned(), entry_type: e.entry_type() }))
          })
          .collect();
        Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
      })
    }
    fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        let now = now_millis();
        st.root_mut(&loc.root, now);
        if loc.segs.is_empty() {
          return if recursive { Ok(((), Vec::new())) } else { Err(err(FsErrorCode::AlreadyExists, &loc.url)) };
        }
        let created_key = if !recursive {
          let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
          ensure(!exists && !key.is_empty(), || err(FsErrorCode::AlreadyExists, &loc.url))?;
          let map = st.root_mut(&loc.root, now);
          State::touch_parent(map, &key, now);
          map.insert(key.clone(), Entry::dir(now));
          key
        } else {
          let mut cur: Vec<String> = Vec::with_capacity(loc.segs.len());
          let mut any_new = false;
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            cur.push(seg.clone());
            let cand = cur.join("/");
            match st.roots[&loc.root].get(&cand).map(Entry::entry_type) {
              Some(EntryType::Symlink) => {
                let (res, ok) = st.resolve(&loc.root, &cur, &loc.url, FOLLOW).map_err(|e| if e.code == FsErrorCode::NotFound { err(FsErrorCode::AlreadyExists, &loc.url) } else { e })?;
                match ok.then(|| st.roots[&loc.root].get(&res)).flatten() {
                  Some(t) if t.is_dir() && is_last => return Ok(((), Vec::new())),
                  Some(t) if t.is_dir() => cur = if res.is_empty() { Vec::new() } else { res.split('/').map(str::to_owned).collect() },
                  Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
                  None => return Err(err(FsErrorCode::AlreadyExists, &loc.url)),
                }
              }
              Some(EntryType::Directory) if is_last => return Ok(((), Vec::new())),
              Some(EntryType::Directory) => {}
              Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
              None => {
                let map = st.root_mut(&loc.root, now);
                State::touch_parent(map, &cand, now);
                map.insert(cand, Entry::dir(now));
                any_new = true;
              }
            }
          }
          if !any_new {
            return Ok(((), Vec::new()));
          }
          cur.join("/")
        };
        let ev_u = loc.ev_url(&created_key, true);
        Ok(((), notify(st, &loc.root, &created_key, &ev_u, WatchEventKind::CreateDir)))
      })
    }
  }
}
