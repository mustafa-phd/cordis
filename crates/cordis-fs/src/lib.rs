//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`) for Cordis.
#![forbid(unsafe_code)]

#[cfg(feature = "local")]
pub mod local;

pub use entry::{
  CopyOptions, DirEntry, EntryType, FileTimes, MkdirOptions, ReadOptions, ReaddirEntry, RealpathResult, RemoveOptions, ResolveAndStatResult, StatOptions, Stats, VersionedText, WalkEntry, WalkOptions,
  WriteOptions, WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
pub use glob::{GlobError, GlobMatcher, GlobPattern};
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
pub use watcher::{ChangeListener, ErrorListener, EventListener, ReadyListener, WatchDisposer, WatchEvent, WatchEventKind, WatchOptions, WatchReady, WatchStream, Watcher};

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
#[cfg(feature = "memory")]
static MEM_DEV_COUNTER: AtomicU64 = AtomicU64::new(1);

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

pub fn match_version(url: &Url, stats: Option<&Stats>, if_match: &str, prefix: &str) -> FsResult<()> {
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
    let b = seg.as_bytes();
    let Some(mut i) = b.iter().position(|&c| c == b'%') else { continue };
    loop {
      let (Some(&h1), Some(&h2)) = (b.get(i + 1), b.get(i + 2)) else {
        return Err(inv_path(url, format!("invalid percent-encoding in {url}")));
      };
      if hierarchical {
        ensure(!(h1 == b'2' && h2.eq_ignore_ascii_case(&b'f')), || inv_path(url, format!("encoded '/' disallowed: {href}")))?;
      }
      ensure(h1.is_ascii_hexdigit() && h2.is_ascii_hexdigit(), || inv_path(url, format!("invalid percent-encoding in {url}")))?;
      match b[i + 3..].iter().position(|&c| c == b'%') {
        Some(rel) => i += 3 + rel,
        None => break,
      }
    }
    let decoded = percent_decode_str(seg).decode_utf8().map_err(|_| inv_path(url, format!("invalid percent-encoding in {url}")))?;
    ensure(!matches!(decoded.as_ref(), "." | ".."), || inv_path(url, format!("encoded dot segment disallowed: {href}")))?;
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
pub fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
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
  pub async fn append(&self, data: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.write_with(data, WriteOptions { append: true, ..Default::default() }).await
  }
  pub async fn remove(&self) -> FsResult<()> {
    self.remove_with(RemoveOptions::default()).await
  }
  pub async fn copy(&self, dest: impl Into<PathInput>) -> FsResult<u64> {
    self.copy_with(dest, CopyOptions::default()).await
  }
  pub async fn rename(&self, dest: impl Into<PathInput>) -> FsResult<FileRef> {
    self.reject_slice("rename")?;
    let to = self.fs.resolve(dest)?;
    self.fs.rename(self.url.clone(), to.clone()).await?;
    Ok(FileRef { fs: self.fs.clone(), url: to, range: None })
  }
}
macro_rules! fileref_fwd {
  ($(fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $ret:ty $(=> reject $act:literal)?;)*) => {
    impl FileRef {
      $(pub async fn $name(&self $(, $arg: $ty)*) -> FsResult<$ret> {
        $(self.reject_slice($act)?;)?
        self.fs.$name(self.url.clone() $(, $arg)*).await
      })*
    }
  };
}
fileref_fwd! {
  fn set_permissions(&self, mode: u32) -> ();
  fn truncate(&self, len: u64) -> () => reject "truncate";
  fn set_times(&self, times: FileTimes) -> ();
  fn stat(&self) -> Stats;
  fn lstat(&self) -> Stats;
  fn exists(&self) -> bool;
  fn remove_with(&self, opts: RemoveOptions) -> () => reject "remove";
  fn copy_with(&self, dest: impl Into<PathInput>, opts: CopyOptions) -> u64 => reject "copy";
  fn hard_link(&self, dest: impl Into<PathInput>) -> () => reject "hard_link";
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
  use cordis_core::lock::{lock, read, write};
  use futures_util::Stream;
  use serde::{Deserialize, Serialize};
  use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, RwLock, Weak},
    task::{Context, Poll, Waker},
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
  struct StreamState {
    queue: VecDeque<WatchEvent>,
    capacity: usize,
    overflow: bool,
    closed: bool,
    waker: Option<Waker>,
  }
  enum StreamOwner {
    Borrowed(Weak<Watcher>),
    Owned(Arc<Watcher>),
  }
  pub struct WatchStream {
    id: u64,
    owner: StreamOwner,
    state: Arc<Mutex<StreamState>>,
  }
  impl WatchStream {
    pub fn take_overflow(&self) -> bool {
      std::mem::replace(&mut lock(&self.state).overflow, false)
    }
  }
  impl Stream for WatchStream {
    type Item = WatchEvent;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
      let mut st = lock(&self.state);
      if let Some(ev) = st.queue.pop_front() {
        return Poll::Ready(Some(ev));
      }
      if st.closed {
        return Poll::Ready(None);
      }
      st.waker = Some(cx.waker().clone());
      Poll::Pending
    }
  }
  impl Drop for WatchStream {
    fn drop(&mut self) {
      match &self.owner {
        StreamOwner::Borrowed(weak) => {
          if let Some(w) = weak.upgrade() {
            drop(write(&w.state).hooks.remove(&self.id));
          }
        }
        StreamOwner::Owned(w) => {
          drop(write(&w.state).hooks.remove(&self.id));
          w.dispose();
        }
      }
    }
  }
  pub struct WatchReady<'a> {
    watcher: &'a Watcher,
    waker_id: Option<u64>,
  }
  impl Future for WatchReady<'_> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
      let mut st = write(&self.watcher.state);
      if st.ready || st.closed {
        if let Some(id) = self.waker_id.take() {
          st.ready_wakers.remove(&id);
        }
        return Poll::Ready(());
      }
      let id = *self.waker_id.get_or_insert_with(|| st.alloc_id());
      st.ready_wakers.insert(id, cx.waker().clone());
      Poll::Pending
    }
  }
  impl Drop for WatchReady<'_> {
    fn drop(&mut self) {
      if let Some(id) = self.waker_id.take() {
        write(&self.watcher.state).ready_wakers.remove(&id);
      }
    }
  }
  enum Hook {
    Change(ChangeListener),
    Event(EventListener),
    Ready(ReadyListener),
    Error(ErrorListener),
    Stream(Arc<Mutex<StreamState>>),
  }
  #[derive(Default)]
  struct State {
    next_id: u64,
    hooks: HashMap<u64, Hook>,
    ready_wakers: HashMap<u64, Waker>,
    ready: bool,
    closed: bool,
    disposer: Option<WatchDisposer>,
    unregister: Option<WatchDisposer>,
  }
  impl State {
    fn alloc_id(&mut self) -> u64 {
      self.next_id += 1;
      self.next_id
    }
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
    fn register_stream(&self, capacity: usize, owner: StreamOwner) -> WatchStream {
      let mut s = write(&self.state);
      let state = Arc::new(Mutex::new(StreamState { queue: VecDeque::new(), capacity: capacity.max(1), overflow: false, closed: s.closed, waker: None }));
      let id = if s.closed {
        0
      } else {
        let id = s.alloc_id();
        s.hooks.insert(id, Hook::Stream(Arc::clone(&state)));
        id
      };
      WatchStream { id, owner, state }
    }
    pub fn stream(self: &Arc<Self>, capacity: usize) -> WatchStream {
      self.register_stream(capacity, StreamOwner::Borrowed(Arc::downgrade(self)))
    }
    pub fn into_stream(self: Arc<Self>, capacity: usize) -> WatchStream {
      let owner = StreamOwner::Owned(Arc::clone(&self));
      self.register_stream(capacity, owner)
    }
    pub fn ready(&self) -> WatchReady<'_> {
      WatchReady { watcher: self, waker_id: None }
    }
    fn add_hook(self: &Arc<Self>, hook: Hook) -> (Box<dyn FnOnce() + Send>, bool) {
      let (id, ready) = {
        let mut s = write(&self.state);
        if s.closed {
          return (Box::new(|| {}), false);
        }
        let id = s.alloc_id();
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
      let (evs, chs, streams) = {
        let s = read(&self.state);
        if s.closed || s.hooks.is_empty() {
          return;
        }
        let (mut e, mut c, mut st) = (Vec::new(), Vec::new(), Vec::new());
        for h in s.hooks.values() {
          match h {
            Hook::Event(f) => e.push(Arc::clone(f)),
            Hook::Change(f) if ev.is_file() => c.push(Arc::clone(f)),
            Hook::Stream(q) => st.push(Arc::clone(q)),
            _ => {}
          }
        }
        (e, c, st)
      };
      let push_stream = |st: &Arc<Mutex<StreamState>>, item: WatchEvent| {
        let waker = {
          let mut g = lock(st);
          if g.closed {
            None
          } else {
            if g.queue.len() >= g.capacity {
              g.queue.pop_front();
              g.overflow = true;
            }
            g.queue.push_back(item);
            g.waker.take()
          }
        };
        if let Some(w) = waker {
          w.wake();
        }
      };
      if evs.is_empty() && chs.is_empty() {
        if let Some((last, rest)) = streams.split_last() {
          rest.iter().for_each(|st| push_stream(st, ev.clone()));
          push_stream(last, ev);
        }
        return;
      }
      streams.iter().for_each(|st| push_stream(st, ev.clone()));
      if chs.is_empty() {
        Self::dispatch(&evs, ev);
      } else {
        Self::dispatch(&evs, ev.clone());
        Self::dispatch(&chs, ev.url);
      }
    }
    pub fn emit_ready(&self) {
      let (ls, wakers) = {
        let mut s = write(&self.state);
        if s.closed || s.ready {
          return;
        }
        s.ready = true;
        let ls: Vec<_> = s.hooks.values().filter_map(|h| if let Hook::Ready(f) = h { Some(Arc::clone(f)) } else { None }).collect();
        (ls, s.ready_wakers.drain().map(|(_, w)| w).collect::<Vec<_>>())
      };
      wakers.into_iter().for_each(Waker::wake);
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
      let (d, u, hooks, ready_wakers) = {
        let mut s = write(&self.state);
        if s.closed {
          return;
        }
        s.closed = true;
        (s.disposer.take(), s.unregister.take(), std::mem::take(&mut s.hooks), s.ready_wakers.drain().map(|(_, w)| w).collect::<Vec<_>>())
      };
      let mut stream_wakers = Vec::new();
      for (_, hook) in hooks {
        if let Hook::Stream(st) = hook {
          let mut g = lock(&st);
          g.closed = true;
          stream_wakers.extend(g.waker.take());
        }
      }
      ready_wakers.into_iter().chain(stream_wakers).for_each(Waker::wake);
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
  use std::{
    collections::{HashMap, HashSet},
    fmt,
  };
  const MAX_BRACE_DEPTH: usize = 16;
  const MAX_EXPANDED: usize = 4096;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum GlobError {
    NestedBraceTooDeep { pattern: String, max_depth: usize },
    PatternTooComplex { pattern: String, max_states: usize },
  }
  impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::NestedBraceTooDeep { pattern, max_depth } => write!(f, "brace depth > {max_depth} in {pattern:?}"),
        Self::PatternTooComplex { pattern, max_states } => write!(f, "glob {pattern:?} exceeds cap {max_states}"),
      }
    }
  }
  impl std::error::Error for GlobError {}

  #[derive(Debug, Clone)]
  enum CompiledGlob {
    Never,
    Lit(String),
    Pat { raw: String, fg: String, fg_pre: Option<usize>, descent: Option<(Vec<String>, bool)>, trail: bool },
  }
  impl CompiledGlob {
    fn compile(raw: &str, orig: &str, braces: bool, cost: &mut usize) -> Result<Self, GlobError> {
      if validate_pat(raw, orig, braces, cost)? {
        return Ok(Self::Never);
      }
      let norm = normalize_leading(raw, braces);
      if let Some(lit) = as_literal(&norm, braces) {
        return Ok(Self::Lit(lit));
      }
      let fg = to_fast_glob(&norm, braces);
      if fast_glob::validate(&fg).is_err() {
        return Ok(Self::Never);
      }
      let fg_pre = fg.strip_suffix("/**").filter(|p| p.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0).map(|mut p| {
        while let Some(n) = p.strip_suffix("/**") {
          p = n;
        }
        p.len()
      });
      let segs = split_top(&norm, braces);
      let descent = (!segs.iter().any(|s| braces && s.contains('{') && (s.contains('/') || s.contains("**"))))
        .then(|| match segs.iter().position(|&s| s == "**") {
          Some(0) => None,
          Some(ds) => Some((segs[..ds].iter().map(|s| to_fast_glob(s, braces)).collect(), true)),
          None => Some((segs.iter().map(|s| to_fast_glob(s, braces)).collect(), false)),
        })
        .flatten();
      let trail = norm.ends_with('/') || (braces && norm.ends_with("/}"));
      Ok(Self::Pat { raw: norm, fg, fg_pre, descent, trail })
    }
    fn matches(&self, path: &str) -> bool {
      match self {
        Self::Never => false,
        Self::Lit(l) => l == path,
        Self::Pat { fg, fg_pre, .. } => fast_glob::glob_match(fg, path) || fg_pre.is_some_and(|n| fast_glob::glob_match(&fg[..n], path)),
      }
    }
    fn can_match_under(&self, dir: &str) -> bool {
      match self {
        Self::Never => false,
        Self::Lit(l) => l.len() > dir.len() && l.starts_with(dir) && l.as_bytes()[dir.len()] == b'/',
        Self::Pat { descent: None, .. } => true,
        Self::Pat { descent: Some((segs, gs)), .. } => {
          let mut it = dir.split('/');
          segs.iter().all(|p| it.next().is_none_or(|d| fast_glob::glob_match(p, d))) && (it.next().is_none() || *gs)
        }
      }
    }
  }

  #[derive(Debug, Clone)]
  pub struct GlobPattern(CompiledGlob);
  impl GlobPattern {
    pub fn try_compile(pat: &str) -> Result<Self, GlobError> {
      let p = pat.trim_end_matches('/');
      Ok(Self(CompiledGlob::compile(p, p, false, &mut 0)?))
    }
    pub fn compile(pat: &str) -> Self {
      Self::try_compile(pat).unwrap_or(Self(CompiledGlob::Never))
    }
    pub fn matches(&self, path: &str) -> bool {
      self.0.matches(path.trim_start_matches('/'))
    }
  }

  #[derive(Debug, Clone, Default)]
  pub struct GlobMatcher {
    literals: HashSet<String>,
    dir_literals: HashSet<String>,
    literal_ancestors: HashSet<String>,
    ext_any: HashSet<String>,
    ext_root: HashSet<String>,
    patterns: Vec<CompiledGlob>,
    seg_buckets: HashMap<String, Vec<usize>>,
    fallback: Vec<usize>,
    has_trail: bool,
    states: usize,
  }
  impl GlobMatcher {
    pub fn try_new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> Result<Self, GlobError> {
      let mut m = Self::default();
      raw.into_iter().try_for_each(|r| m.push_raw(r.as_ref()))?;
      Ok(m)
    }
    pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(raw: I) -> Self {
      let mut m = Self::default();
      raw.into_iter().for_each(|r| _ = m.push_raw(r.as_ref()));
      m
    }
    fn any_in(&self, first: &str, f: impl Fn(&CompiledGlob) -> bool) -> bool {
      let any = |v: &[usize]| v.iter().any(|&i| f(&self.patterns[i]));
      self.seg_buckets.get(first).is_some_and(|v| any(v)) || any(&self.fallback)
    }
    fn matches_inner(&self, path: &str, is_dir: bool) -> bool {
      let n = path.trim_start_matches('/');
      if n.is_empty() {
        return false;
      }
      if self.literals.contains(n) || (is_dir && self.dir_literals.contains(n)) {
        return true;
      }
      let slash = n.find('/');
      let first = slash.map_or(n, |i| &n[..i]);
      if (!self.ext_any.is_empty() || (!slash.is_some() && !self.ext_root.is_empty()))
        && n.rsplit('/').next().and_then(|f| f.rsplit_once('.')).map(|(_, e)| e).filter(|e| !e.is_empty()).is_some_and(|e| self.ext_any.contains(e) || (slash.is_none() && self.ext_root.contains(e)))
      {
        return true;
      }
      self.any_in(first, |p| p.matches(n))
        || (is_dir && self.has_trail && self.any_in(first, |p| matches!(p, CompiledGlob::Pat { trail: true, .. })) && {
          let mut ws = String::with_capacity(n.len() + 1);
          ws.push_str(n);
          ws.push('/');
          self.any_in(first, |p| matches!(p, CompiledGlob::Pat { trail: true, .. }) && p.matches(&ws))
        })
    }
    pub fn is_match(&self, path: &str) -> bool {
      self.matches_inner(path, false)
    }
    pub(super) fn is_match_dir(&self, path: &str) -> bool {
      self.matches_inner(path, true)
    }
    pub fn static_prefix_dirs(&self) -> Vec<String> {
      if !self.ext_any.is_empty() || !self.ext_root.is_empty() {
        return Vec::new();
      }
      let from_lit = |l: &str| split_prefix(l.rsplit_once('/').map_or("", |(d, _)| d));
      common_prefix(self.literals.iter().map(|l| from_lit(l)).chain(self.patterns.iter().map(|p| match p {
        CompiledGlob::Pat { raw, .. } => raw_prefix(raw),
        CompiledGlob::Lit(l) => from_lit(l),
        CompiledGlob::Never => Vec::new(),
      })))
    }
    pub fn max_depth(&self) -> Option<usize> {
      if !self.ext_any.is_empty() {
        return None;
      }
      if self.literals.is_empty() && self.patterns.is_empty() && self.ext_root.is_empty() {
        return Some(0);
      }
      let ld = |l: &str| l.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1;
      let best = self.literals.iter().map(|l| ld(l)).max().unwrap_or(0).max(usize::from(!self.ext_root.is_empty()));
      self.patterns.iter().try_fold(best, |b, p| match p {
        CompiledGlob::Never => Some(b),
        CompiledGlob::Lit(l) => Some(b.max(ld(l))),
        CompiledGlob::Pat { raw, .. } => Some(b.max(raw_max_slashes(raw)? + 1)),
      })
    }
    pub fn can_match_under(&self, dir_rel: &str) -> bool {
      let d = dir_rel.trim_matches('/');
      if d.is_empty() {
        return !self.literals.is_empty() || !self.patterns.is_empty() || !self.ext_any.is_empty() || !self.ext_root.is_empty();
      }
      !self.ext_any.is_empty() || self.literal_ancestors.contains(d) || self.any_in(d.split('/').next().unwrap_or(d), |p| p.can_match_under(d))
    }
    fn push_raw(&mut self, raw: &str) -> Result<(), GlobError> {
      let t = raw.trim_start_matches('/');
      if t.is_empty() {
        return Ok(());
      }
      if let Some(lit) = as_literal(t, true) {
        if let Some(d) = lit.strip_suffix('/').filter(|d| !d.is_empty()) {
          self.dir_literals.insert(d.to_owned());
        }
        let mut end = lit.len();
        while let Some(pos) = lit[..end].rfind('/') {
          if pos > 0 {
            self.literal_ancestors.insert(lit[..pos].to_owned());
          }
          end = pos;
        }
        self.literals.insert(lit);
        return Ok(());
      }
      if let Some((any, exts)) = extract_ext(t)
        && !validate_pat(t, raw, true, &mut self.states)?
      {
        (if any { &mut self.ext_any } else { &mut self.ext_root }).extend(exts);
        return Ok(());
      }
      let compiled = CompiledGlob::compile(t, raw, true, &mut self.states)?;
      if let CompiledGlob::Pat { ref raw, trail, .. } = compiled {
        self.has_trail |= trail;
        let idx = self.patterns.len();
        match first_segments(raw) {
          Some(segs) => segs.into_iter().for_each(|s| self.seg_buckets.entry(s).or_default().push(idx)),
          None => self.fallback.push(idx),
        }
      }
      self.patterns.push(compiled);
      Ok(())
    }
  }

  fn validate_pat(s: &str, orig: &str, braces: bool, cost: &mut usize) -> Result<bool, GlobError> {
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
              return Err(GlobError::NestedBraceTooDeep { pattern: orig.into(), max_depth: MAX_BRACE_DEPTH });
            }
            stack.last_mut().into_iter().for_each(|p| *p = (*p).max(d));
          }
          i += 1;
        }
        _ => i += s[i..].chars().next().map_or(1, char::len_utf8),
      }
    }
    if *cost > MAX_EXPANDED {
      return Err(GlobError::PatternTooComplex { pattern: orig.into(), max_states: MAX_EXPANDED });
    }
    Ok(dangling)
  }
  fn to_fast_glob(norm: &str, braces: bool) -> String {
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
          return Some((
            {
              alts.push(&s[start..i]);
              alts
            },
            i + 1,
          ));
        }
        b'}' => (nest, i) = (nest - 1, i + 1),
        _ => i += 1,
      }
    }
    None
  }
  fn normalize_leading(s: &str, braces: bool) -> String {
    let t = s.trim_start_matches('/');
    if braces
      && t.starts_with('{')
      && let Some((alts, len)) = find_brace(t)
    {
      return format!("{{{}}}{}", alts.into_iter().map(|a| normalize_leading(a, true)).collect::<Vec<_>>().join(","), &t[len..]);
    }
    t.to_owned()
  }
  fn brace_alts(s: &str) -> Option<Vec<&str>> {
    s.starts_with('{').then(|| find_brace(s)).flatten().filter(|(a, l)| *l == s.len() && !a.is_empty()).map(|(a, _)| a)
  }
  fn extract_ext(t: &str) -> Option<(bool, Vec<String>)> {
    let (any, rest) = if let Some(r) = t.strip_prefix("**/*.") { (true, r) } else { (false, t.strip_prefix("*.")?) };
    let ok = |s: &str| as_literal(s, true).filter(|e| !e.is_empty() && !e.contains('/') && !e.contains('.'));
    if let Some(ext) = ok(rest) {
      return Some((any, vec![ext]));
    }
    brace_alts(rest)?.into_iter().map(ok).collect::<Option<Vec<_>>>().map(|e| (any, e))
  }
  fn split_prefix(dir: &str) -> Vec<String> {
    dir.split('/').take_while(|s| !matches!(*s, "" | "." | "..")).map(str::to_owned).collect()
  }
  fn common_prefix(iter: impl IntoIterator<Item = Vec<String>>) -> Vec<String> {
    let mut common: Option<Vec<String>> = None;
    for segs in iter {
      match &mut common {
        None => common = Some(segs),
        Some(cur) => cur.truncate(cur.iter().zip(&segs).take_while(|(a, b)| a == b).count()),
      }
      if common.as_ref().is_some_and(Vec::is_empty) {
        return Vec::new();
      }
    }
    common.unwrap_or_default()
  }
  fn raw_prefix(s: &str) -> Vec<String> {
    if s.starts_with('{')
      && let Some((alts, _)) = find_brace(s)
    {
      return if alts.is_empty() { Vec::new() } else { common_prefix(alts.into_iter().map(raw_prefix)) };
    }
    let (mut lead, mut i, b) = (String::new(), 0, s.as_bytes());
    while i < b.len() {
      match b[i] {
        b'\\' => match s[i + 1..].chars().next() {
          Some(c) => (lead.push(c), i += 1 + c.len_utf8()).0,
          None => break,
        },
        b'*' | b'?' | b'[' | b'{' => break,
        _ => match s[i..].chars().next() {
          Some(c) => (lead.push(c), i += c.len_utf8()).0,
          None => break,
        },
      }
    }
    split_prefix(if &s[i..] == "**" && lead.ends_with('/') { lead.trim_end_matches('/') } else { lead.rsplit_once('/').map_or("", |(d, _)| d) })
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
  fn split_top(s: &str, braces: bool) -> Vec<&str> {
    let (b, mut i, mut start, mut out) = (s.as_bytes(), 0, 0, Vec::new());
    while i < b.len() {
      match b[i] {
        b'\\' => i = (i + 2).min(b.len()),
        b'{' if braces => i += find_brace(&s[i..]).map_or(1, |(_, l)| l),
        b'/' => (out.push(&s[start..i]), i += 1, start = i).0,
        _ => i += 1,
      }
    }
    out.push(&s[start..]);
    out
  }
  fn first_segments(raw: &str) -> Option<Vec<String>> {
    let segs = split_top(raw, true);
    let first = (segs.len() >= 2).then_some(segs[0])?;
    if let Some(lit) = as_literal(first, true).filter(|l| !l.is_empty()) {
      return Some(vec![lit]);
    }
    brace_alts(first)?.into_iter().map(|a| as_literal(a, true).filter(|s| !s.is_empty() && !s.contains('/'))).collect()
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
  use super::{FsError, FsResult, GlobPattern, glob::as_literal, path_prefix_match};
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
      let p = create_filter(filter)?;
      Ok(match filter {
        WatchFilter::Patterns(_) => Self::Patterns(p),
        WatchFilter::Predicate(_) => Self::Predicate(p),
      })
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
  fn matches_upward(pat: &GlobPattern, path: &str, min_len: usize) -> bool {
    let mut end = path.len();
    while end >= min_len {
      if pat.matches(&path[..end]) {
        return true;
      }
      match path[..end].rfind('/') {
        Some(pos) if pos > 0 && pos >= min_len => end = pos,
        _ => break,
      }
    }
    false
  }
  pub fn create_filter(filter: &WatchFilter) -> FsResult<FilterPredicate> {
    let WatchFilter::Patterns(entries) = filter else {
      return Ok(match filter {
        WatchFilter::Predicate(p) => Arc::clone(p),
        _ => unreachable!(),
      });
    };
    let (mut rules, mut global, mut by_first, mut max_pos) = (Vec::with_capacity(entries.len()), Vec::new(), std::collections::HashMap::<String, Vec<usize>>::new(), None);
    for (idx, entry) in entries.iter().enumerate() {
      let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
      let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
      let base: Vec<_> = segs.iter().map_while(|s| as_literal(s, false)).collect();
      if !neg {
        max_pos = Some(idx);
      }
      match base.first() {
        Some(first) => by_first.entry(first.clone()).or_default().push(idx),
        None => global.push(idx),
      }
      let pat = (base.len() < segs.len()).then(|| GlobPattern::try_compile(&segs.join("/")).map_err(|e| FsError::invalid_path(None, e.to_string()))).transpose()?;
      rules.push((neg, base.join("/"), pat));
    }
    Ok(Arc::new(move |path: &str, is_dir: bool| {
      let first = path.split('/').next().unwrap_or("");
      let bucket = (!first.is_empty()).then(|| by_first.get(first).map(Vec::as_slice)).flatten().unwrap_or(&[]);
      let find_best = |idxs: &[usize], floor: Option<usize>| {
        idxs.iter().rev().copied().take_while(|&i| floor.is_none_or(|f| i > f)).find(|&i| {
          let (_, ref base, ref pat) = rules[i];
          path_prefix_match(base, path) && pat.as_ref().is_none_or(|g| matches_upward(g, path, base.len()))
        })
      };
      let b_best = find_best(bucket, None);
      let best = find_best(&global, b_best).or(b_best);
      if best.is_some_and(|i| !rules[i].0) {
        return true;
      }
      if !is_dir {
        return false;
      }
      let min_idx = best.map_or(0, |i| i + 1);
      if path.is_empty() {
        return max_pos.is_some_and(|m| m >= min_idx);
      }
      let has_pos = |idxs: &[usize]| idxs.iter().rev().copied().take_while(|&i| i >= min_idx).any(|i| !rules[i].0 && (path_prefix_match(&rules[i].1, path) || path_prefix_match(path, &rules[i].1)));
      has_pos(&global) || has_pos(bucket)
    }))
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
  ignore_missing: bool,
}
struct WalkState {
  fs: Fs,
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  static_prefix: Vec<String>,
  stack: Vec<WalkFrame>,
  frame_dirs: Vec<WalkFrame>,
  cur: Option<WalkFrame>,
  pending: VecDeque<(String, EntryType)>,
  prefix_pending: VecDeque<WalkEntry>,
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
  fn can_descend(&self, rel: &str, depth: usize) -> bool {
    self.opts.max_depth.is_none_or(|m| depth < m) && self.matcher.as_ref().is_none_or(|m| m.can_match_under(rel))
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
      self.frame_dirs.push(WalkFrame { url: Arc::new(du), canon: canon.map(Arc::new), rel: rel.clone(), depth: depth + 1, ignore_missing: false });
    }
    yield_dir.then_some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth })
  }
  async fn stat_is_dir(&self, url: &Url, follow: bool) -> FsResult<Option<bool>> {
    match self.fs.stat_with(url, StatOptions { follow }).await {
      Ok(st) => Ok(Some(st.entry_type == EntryType::Directory)),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory | FsErrorCode::InterceptDenied) => Ok(Some(false)),
      Err(e) if e.code == FsErrorCode::NotSupported => Ok(None),
      Err(e) => Err(e),
    }
  }
  async fn init_walk(&mut self, root_url: Url) -> FsResult<bool> {
    self.fs.check_policy(&root_url, FsPermissionSet::READ, "walk")?;
    if self.opts.max_depth == Some(0) {
      return Ok(false);
    }
    let prefix = std::mem::take(&mut self.static_prefix);
    if prefix.is_empty() {
      let canon = if self.opts.follow_symlinks { self.visit_canon(self.fs.realpath(&root_url).await?).map(Arc::new) } else { None };
      self.stack.push(WalkFrame { url: Arc::new(root_url), canon, rel: String::new(), depth: 1, ignore_missing: false });
      return Ok(true);
    }
    let (mut cur_dir, mut cur_rel, mut pending_m, mut verified_dir) = (root_url, String::new(), Vec::new(), false);
    for (idx, seg) in prefix.iter().enumerate() {
      let depth = idx + 1;
      cur_rel.extend([if cur_rel.is_empty() { "" } else { "/" }, seg.as_str()]);
      if self.opts.max_depth.is_some_and(|m| depth > m) || self.is_excluded(&cur_rel, true) {
        return Ok(false);
      }
      let entry_url = resolve_path([seg.as_str()], Some(&cur_dir))?;
      let mut dir_url = entry_url.clone();
      ensure_trailing_slash(&mut dir_url);
      if !self.permits_read(&entry_url) || !self.permits_read(&dir_url) {
        return Ok(false);
      }
      if !self.opts.follow_symlinks {
        match self.stat_is_dir(&entry_url, false).await? {
          Some(false) => return Ok(false),
          v => verified_dir = v == Some(true),
        }
      }
      if self.matches_entry(&cur_rel, depth, true) {
        pending_m.push(WalkEntry { url: entry_url, relative_path: cur_rel.clone(), entry_type: EntryType::Directory, depth });
      }
      cur_dir = dir_url;
    }
    let canon = if self.opts.follow_symlinks {
      match self.fs.realpath(&cur_dir).await {
        Ok(c) => match self.visit_canon(c) {
          Some(c) => Some(c),
          None => return Ok(false),
        },
        Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory | FsErrorCode::InterceptDenied) => return Ok(false),
        Err(e) => return Err(e),
      }
    } else {
      None
    };
    if !pending_m.is_empty() && !verified_dir && self.stat_is_dir(&cur_dir, self.opts.follow_symlinks).await? == Some(false) {
      return Ok(false);
    }
    self.prefix_pending.extend(pending_m);
    if self.can_descend(&cur_rel, prefix.len()) {
      self.stack.push(WalkFrame { url: Arc::new(cur_dir), canon: canon.map(Arc::new), rel: cur_rel, depth: 1 + prefix.len(), ignore_missing: true });
    }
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
    if let Some(entry) = self.prefix_pending.pop_front() {
      self.yielded += 1;
      return Some(Ok(entry));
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
        let descend = (is_dir || is_sym) && self.can_descend(&rel, depth);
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
        Err(e) if e.code == FsErrorCode::InterceptDenied || (frame.ignore_missing && matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory)) => continue,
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

fn compile_glob<I: IntoIterator<Item = S>, S: AsRef<str>>(patterns: I) -> FsResult<GlobMatcher> {
  GlobMatcher::try_new(patterns).map_err(|e| FsError::invalid_path(None, format!("invalid glob pattern: {e}")).with_cause(e))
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
      let exclude = (!opts.exclude.is_empty()).then(|| compile_glob(&opts.exclude)).transpose()?;
      if empty_glob {
        self.check_policy(&root_url, FsPermissionSet::READ, "glob")?;
        return Ok(None);
      }
      if let Some(md) = matcher.as_ref().and_then(GlobMatcher::max_depth) {
        opts.max_depth = Some(opts.max_depth.map_or(md, |o| o.min(md)));
      }
      let static_prefix = matcher.as_ref().map(GlobMatcher::static_prefix_dirs).unwrap_or_default();
      Ok(Some(WalkState {
        fs: self.clone(),
        opts,
        exclude,
        matcher,
        static_prefix,
        stack: Vec::new(),
        frame_dirs: Vec::new(),
        cur: None,
        pending: VecDeque::new(),
        prefix_pending: VecDeque::new(),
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
      match compile_glob(it) {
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
    MAX_LINKS, OpContext, RangeCapability, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, StatOptions, Stats, SupportedOps, WatchDisposer, WatchEvent, WatchEventKind, Watcher,
    WriteOptions, WriteResult, bytes_stream, clamp_range, ensure, ensure_trailing_slash, fserr, now_millis, percent_decode_segment, resolve_path,
  };
  use cordis_core::lock::{read, write};
  use futures_util::{StreamExt, stream};
  use serde::{Deserialize, Serialize};
  use std::{
    borrow::Cow,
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
  fn not_found(u: &Url) -> FsError {
    fserr(FsErrorCode::NotFound, u, "not found")
  }
  fn is_dir_err(u: &Url) -> FsError {
    fserr(FsErrorCode::IsADirectory, u, "is a directory")
  }
  fn not_dir_err(u: &Url) -> FsError {
    fserr(FsErrorCode::NotADirectory, u, "not a directory")
  }
  fn exists_err(u: &Url) -> FsError {
    fserr(FsErrorCode::AlreadyExists, u, "already exists")
  }
  type Notes = Vec<(Arc<Watcher>, WatchEvent)>;

  struct FileInode {
    ino: u64,
    data: Vec<u8>,
    mtime: i64,
    mode: u32,
    version: String,
    nlink: usize,
  }
  #[derive(Clone)]
  enum NodeKind {
    Dir(HashMap<String, Node>),
    File(u64),
    Symlink(String),
  }
  #[derive(Clone)]
  struct Node {
    kind: NodeKind,
    mtime: i64,
    mode: u32,
  }
  impl Node {
    fn dir(mtime: i64) -> Self {
      Self { kind: NodeKind::Dir(HashMap::new()), mtime, mode: 0o755 }
    }
    fn file(ino: u64) -> Self {
      Self { kind: NodeKind::File(ino), mtime: 0, mode: 0 }
    }
    fn is_dir(&self) -> bool {
      matches!(self.kind, NodeKind::Dir(_))
    }
    fn entry_type(&self) -> EntryType {
      match &self.kind {
        NodeKind::Dir(_) => EntryType::Directory,
        NodeKind::File(_) => EntryType::File,
        NodeKind::Symlink(_) => EntryType::Symlink,
      }
    }
    fn stats(&self, inodes: &HashMap<u64, FileInode>, dev: u64) -> Stats {
      match &self.kind {
        NodeKind::File(ino) => {
          let f = &inodes[ino];
          Stats { entry_type: EntryType::File, size: f.data.len() as u64, mtime_ms: f.mtime, mode: Some(f.mode), version: Some(f.version.clone()), dev: Some(dev), ino: Some(f.ino) }
        }
        _ => Stats { entry_type: self.entry_type(), size: 0, mtime_ms: self.mtime, mode: Some(self.mode), version: None, dev: None, ino: None },
      }
    }
    fn get(&self, segs: &[String]) -> Option<&Self> {
      let mut cur = self;
      for s in segs {
        match &cur.kind {
          NodeKind::Dir(ch) => cur = ch.get(s)?,
          _ => return None,
        }
      }
      Some(cur)
    }
    fn get_mut(&mut self, segs: &[String]) -> Option<&mut Self> {
      let mut cur = self;
      for s in segs {
        match &mut cur.kind {
          NodeKind::Dir(ch) => cur = ch.get_mut(s)?,
          _ => return None,
        }
      }
      Some(cur)
    }
    fn insert_at(&mut self, segs: &[String], node: Self, now: i64) -> Option<Self> {
      let (leaf, par) = segs.split_last()?;
      let p = self.get_mut(par)?;
      p.mtime = now;
      if let NodeKind::Dir(ch) = &mut p.kind { ch.insert(leaf.clone(), node) } else { None }
    }
    fn remove_at(&mut self, segs: &[String], now: i64) -> Option<Self> {
      let (leaf, par) = segs.split_last()?;
      let p = self.get_mut(par)?;
      p.mtime = now;
      if let NodeKind::Dir(ch) = &mut p.kind { ch.remove(leaf) } else { None }
    }
    fn subtree_max_depth(&self) -> usize {
      match &self.kind {
        NodeKind::Dir(ch) => ch.values().map(|c| 1 + c.subtree_max_depth()).max().unwrap_or(0),
        _ => 0,
      }
    }
    fn collect_postorder(&self, cur: &mut Vec<String>, out: &mut Vec<(Vec<String>, bool)>) {
      if let NodeKind::Dir(ch) = &self.kind {
        for (k, v) in ch {
          cur.push(k.clone());
          v.collect_postorder(cur, out);
          cur.pop();
        }
      }
      out.push((cur.clone(), self.is_dir()));
    }
    fn collect_moved(&self, old_cur: &mut Vec<String>, new_cur: &mut Vec<String>, out: &mut Vec<(Vec<String>, Vec<String>, bool)>) {
      out.push((old_cur.clone(), new_cur.clone(), self.is_dir()));
      if let NodeKind::Dir(ch) = &self.kind {
        for (k, v) in ch {
          old_cur.push(k.clone());
          new_cur.push(k.clone());
          v.collect_moved(old_cur, new_cur, out);
          old_cur.pop();
          new_cur.pop();
        }
      }
    }
  }

  #[derive(Clone, Copy)]
  struct Quotas {
    max_file: usize,
    max_total: usize,
    max_entries: usize,
    max_seg: usize,
    max_depth: usize,
  }
  struct Sub {
    id: u64,
    watcher: Weak<Watcher>,
    filter: Option<CompiledWatchFilter>,
  }
  #[derive(Clone)]
  struct Loc {
    root: String,
    segs: Vec<String>,
    trail: bool,
    url: Url,
  }
  impl Loc {
    fn ev_url(&self, segs: &[String]) -> Url {
      if segs == self.segs.as_slice() { self.url.clone() } else { segs_to_url(&self.root, segs, false).unwrap_or_else(|_| self.url.clone()) }
    }
    fn check_file(&self, has_im: bool) -> FsResult<()> {
      ensure(!self.trail && !self.segs.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &self.url, "is a directory"))
    }
  }

  #[derive(Default)]
  struct State {
    roots: HashMap<String, Node>,
    inodes: HashMap<u64, FileInode>,
    total_bytes: usize,
    total_entries: usize,
    next_ino: u64,
    next_ver: u64,
    next_sub: u64,
    subs: HashMap<String, HashMap<Vec<String>, Vec<Sub>>>,
  }
  impl State {
    fn next_version(&mut self) -> String {
      self.next_ver += 1;
      format!("v{}", self.next_ver)
    }
    fn alloc_file(&mut self, data: Vec<u8>, mtime: i64, mode: u32, version: String) -> u64 {
      self.next_ino += 1;
      let ino = self.next_ino;
      self.inodes.insert(ino, FileInode { ino, data, mtime, mode, version, nlink: 1 });
      ino
    }
    fn unlink_node(&mut self, node: &Node) -> (usize, usize) {
      match &node.kind {
        NodeKind::Dir(ch) => ch.values().fold((0, 1), |(b, e), c| {
          let (cb, ce) = self.unlink_node(c);
          (b + cb, e + ce)
        }),
        NodeKind::File(ino) => {
          let freed = if let Some(f) = self.inodes.get_mut(ino) {
            f.nlink -= 1;
            if f.nlink == 0 { self.inodes.remove(ino).map_or(0, |old| old.data.len()) } else { 0 }
          } else {
            0
          };
          (freed, 1)
        }
        NodeKind::Symlink(t) => (t.len(), 1),
      }
    }
    fn freed_if_replaced(&self, node: &Node) -> usize {
      match &node.kind {
        NodeKind::Dir(_) => 0,
        NodeKind::File(ino) => self.inodes.get(ino).filter(|f| f.nlink == 1).map_or(0, |f| f.data.len()),
        NodeKind::Symlink(t) => t.len(),
      }
    }
    fn root_mut(&mut self, root: &str, now: i64) -> &mut Node {
      self.roots.entry(root.to_owned()).or_insert_with(|| Node::dir(now))
    }
    fn get(&self, root: &str, segs: &[String]) -> Option<&Node> {
      self.roots.get(root).and_then(|t| t.get(segs))
    }
    fn get_mut(&mut self, root: &str, segs: &[String]) -> Option<&mut Node> {
      self.roots.get_mut(root).and_then(|t| t.get_mut(segs))
    }
    fn check_quotas(&self, q: Quotas, bd: isize, ed: isize, flen: Option<usize>, url: &Url) -> FsResult<()> {
      ensure(!flen.is_some_and(|n| n > q.max_file), || fserr(FsErrorCode::Unknown, url, "exceeds max_file_bytes"))?;
      ensure(!(bd > 0 && self.total_bytes.saturating_add(bd as usize) > q.max_total), || fserr(FsErrorCode::Unknown, url, "exceeds max_total_bytes"))?;
      ensure(!(ed > 0 && self.total_entries.saturating_add(ed as usize) > q.max_entries), || fserr(FsErrorCode::Unknown, url, "exceeds max_entries"))
    }
    fn apply_delta(&mut self, bd: isize, ed: isize) {
      (self.total_bytes, self.total_entries) = (self.total_bytes.saturating_add_signed(bd), self.total_entries.saturating_add_signed(ed));
    }
    fn normalize_missing<'a>(segs: &'a [String], start_idx: usize) -> Cow<'a, [String]> {
      if !segs[start_idx..].iter().any(|s| s == "..") {
        return Cow::Borrowed(segs);
      }
      let mut out = segs[..start_idx].to_vec();
      for s in &segs[start_idx..] {
        if s == ".." {
          out.pop();
        } else {
          out.push(s.clone());
        }
      }
      Cow::Owned(out)
    }
    fn resolve<'a, 's>(&'s self, root: &str, segs: &'a [String], url: &Url, flags: (bool, bool, bool), q: Quotas) -> FsResult<(Cow<'a, [String]>, Option<&'s Node>)> {
      let (follow_leaf, allow_miss, deep_miss) = flags;
      if segs.is_empty() {
        return Ok((Cow::Borrowed(&[]), self.roots.get(root)));
      }
      let Some(tree) = self.roots.get(root) else {
        return if deep_miss || (allow_miss && segs.len() == 1) { Ok((Self::normalize_missing(segs, 0), None)) } else { Err(not_found(url)) };
      };
      let mut cur_node = tree;
      for (idx, seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        if seg == ".." {
          return self.resolve_slow(tree, segs, url, flags, q, idx).map(|(p, n)| (Cow::Owned(p), n));
        }
        match &cur_node.kind {
          NodeKind::Dir(ch) => match ch.get(seg) {
            Some(Node { kind: NodeKind::Symlink(_), .. }) if !is_last || follow_leaf => {
              return self.resolve_slow(tree, segs, url, flags, q, idx).map(|(p, n)| (Cow::Owned(p), n));
            }
            Some(n) if !is_last && !n.is_dir() => return Err(not_dir_err(url)),
            Some(n) => cur_node = n,
            None if (is_last && allow_miss) || deep_miss => return Ok((Self::normalize_missing(segs, idx + 1), None)),
            None => return Err(not_found(url)),
          },
          _ => return Err(not_dir_err(url)),
        }
      }
      Ok((Cow::Borrowed(segs), Some(cur_node)))
    }
    fn resolve_slow<'s>(
      &self, tree: &'s Node, segs: &[String], url: &Url, (follow_leaf, allow_miss, deep_miss): (bool, bool, bool), q: Quotas, start_idx: usize,
    ) -> FsResult<(Vec<String>, Option<&'s Node>)> {
      let push = |cur: &mut Vec<String>, s: String| -> FsResult<()> {
        if s == ".." {
          cur.pop();
          return Ok(());
        }
        ensure(s.len() <= q.max_seg, || FsError::invalid_path(Some(url.clone()), "segment too long"))?;
        cur.push(s);
        ensure(cur.len() <= q.max_depth, || FsError::invalid_path(Some(url.clone()), "path too deep"))
      };
      let mut cur = segs[..start_idx].to_vec();
      let mut stack: Vec<&'s Node> = Vec::with_capacity(segs.len());
      let mut cur_node = tree;
      for s in &segs[..start_idx] {
        match &cur_node.kind {
          NodeKind::Dir(ch) => {
            cur_node = ch.get(s).ok_or_else(|| not_found(url))?;
            stack.push(cur_node);
          }
          _ => return Err(not_dir_err(url)),
        }
      }
      let mut queue: VecDeque<String> = segs[start_idx..].iter().cloned().collect();
      let mut links = 0usize;
      while let Some(seg) = queue.pop_front() {
        let is_last = queue.is_empty();
        if seg == ".." {
          cur.pop();
          stack.pop();
          continue;
        }
        ensure(seg.len() <= q.max_seg, || FsError::invalid_path(Some(url.clone()), "segment too long"))?;
        ensure(cur.len() < q.max_depth, || FsError::invalid_path(Some(url.clone()), "path too deep"))?;
        let parent = stack.last().copied().unwrap_or(tree);
        let NodeKind::Dir(ch) = &parent.kind else { return Err(not_dir_err(url)) };
        match ch.get(&seg) {
          Some(Node { kind: NodeKind::Symlink(target), .. }) if !is_last || follow_leaf => {
            ensure(links < MAX_LINKS, || FsError::invalid_path(Some(url.clone()), "too many symlinks"))?;
            links += 1;
            if target.starts_with('/') {
              cur.clear();
              stack.clear();
            }
            let parts: Vec<&str> = target.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
            ensure(queue.len().saturating_add(parts.len()) <= q.max_depth.saturating_mul(4), || FsError::invalid_path(Some(url.clone()), "path too deep"))?;
            for p in parts.into_iter().rev() {
              ensure(p == ".." || p.len() <= q.max_seg, || FsError::invalid_path(Some(url.clone()), "segment too long"))?;
              queue.push_front(p.to_owned());
            }
          }
          Some(n) if !is_last && !n.is_dir() => return Err(not_dir_err(url)),
          Some(n) => {
            cur.push(seg);
            stack.push(n);
          }
          None if is_last && allow_miss => {
            cur.push(seg);
            return Ok((cur, None));
          }
          None if deep_miss => {
            cur.push(seg);
            queue.into_iter().try_for_each(|r| push(&mut cur, r))?;
            return Ok((cur, None));
          }
          None => return Err(not_found(url)),
        }
      }
      Ok((cur, Some(stack.last().copied().unwrap_or(tree))))
    }
  }

  fn segs_to_url(root: &str, segs: &[String], trail: bool) -> FsResult<Url> {
    let mut u = Url::parse(root).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
    if !segs.is_empty() {
      let mut p = String::with_capacity(segs.iter().map(|s| s.len() + 1).sum::<usize>() + 1);
      for s in segs {
        p.push('/');
        for chunk in percent_encoding::utf8_percent_encode(s, crate::NAME_ENCODE_SET) {
          p.push_str(chunk);
        }
      }
      if trail {
        p.push('/');
      }
      u.set_path(&p);
    } else if trail {
      ensure_trailing_slash(&mut u);
    }
    Ok(u)
  }
  fn locate(url: Url, q: Quotas) -> FsResult<Loc> {
    let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
    let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
    for raw in path.split('/').filter(|s| !s.is_empty()) {
      let dec = percent_decode_segment(raw, &url)?;
      ensure(!matches!(dec.as_str(), "." | "..") && !dec.contains('/'), || FsError::invalid_path(Some(url.clone()), "dot or slash segment disallowed"))?;
      ensure(dec.len() <= q.max_seg, || FsError::invalid_path(Some(url.clone()), "segment too long"))?;
      segs.push(dec);
    }
    ensure(segs.len() <= q.max_depth, || FsError::invalid_path(Some(url.clone()), "path too deep"))?;
    Ok(Loc { root, segs, trail, url })
  }
  fn notify(st: &mut State, root: &str, segs: &[String], url: &Url, kind: WatchEventKind) -> Notes {
    let Some(by_prefix) = st.subs.get_mut(root) else { return Vec::new() };
    let mut out = Vec::new();
    for depth in 0..=segs.len() {
      let Some(bucket) = by_prefix.get_mut(&segs[..depth]) else { continue };
      let mut rel_cache: Option<String> = None;
      bucket.retain(|sub| {
        let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else { return false };
        if depth == segs.len() || sub.filter.as_ref().is_none_or(|f| f.matches(rel_cache.get_or_insert_with(|| segs[depth..].join("/")), kind.is_dir())) {
          out.push((w, WatchEvent { url: url.clone(), kind }));
        }
        true
      });
      if bucket.is_empty() {
        by_prefix.remove(&segs[..depth]);
      }
    }
    if by_prefix.is_empty() {
      st.subs.remove(root);
    }
    out
  }
  fn notify_subtree<'a>(st: &mut State, root: &str, items: impl IntoIterator<Item = (&'a [String], bool)>, root_segs: &[String], root_url: &Url, fk: WatchEventKind, dk: WatchEventKind) -> Notes {
    if !st.subs.contains_key(root) {
      return Vec::new();
    }
    let mut out = Vec::new();
    for (segs, is_dir) in items {
      let u = if segs == root_segs {
        root_url.clone()
      } else if let Ok(u) = segs_to_url(root, segs, is_dir) {
        u
      } else {
        continue;
      };
      out.extend(notify(st, root, segs, &u, if is_dir { dk } else { fk }));
    }
    out
  }

  pub struct MemoryFs {
    dev: u64,
    quotas: Quotas,
    state: Arc<RwLock<State>>,
  }
  impl Default for MemoryFs {
    fn default() -> Self {
      Self::new()
    }
  }
  impl MemoryFs {
    pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
    pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
    pub const DEFAULT_MAX_ENTRIES: usize = 65_536;
    pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 255;
    pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;
    pub const MAX_SYMLINK_TARGET_BYTES: usize = 4096;
    pub const FULL_CAPABILITIES: Capabilities = Capabilities {
      range: Some(RangeCapability::Signed),
      atomic: true,
      exclusive: true,
      conditional: ConditionalCapabilities { stat: true, read: true, write: true },
      append: true,
      local_confinement: false,
    };
    pub fn new() -> Self {
      let quotas = Quotas {
        max_file: Self::DEFAULT_MAX_FILE_BYTES,
        max_total: Self::DEFAULT_MAX_TOTAL_BYTES,
        max_entries: Self::DEFAULT_MAX_ENTRIES,
        max_seg: Self::DEFAULT_MAX_SEGMENT_BYTES,
        max_depth: Self::DEFAULT_MAX_PATH_DEPTH,
      };
      Self { dev: crate::MEM_DEV_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed), quotas, state: Arc::new(RwLock::new(State { next_sub: 1, ..Default::default() })) }
    }
    pub fn with_max_file_bytes(mut self, n: usize) -> Self {
      self.quotas.max_file = n;
      self
    }
    pub fn with_max_total_bytes(mut self, n: usize) -> Self {
      self.quotas.max_total = n;
      self
    }
    pub fn with_max_entries(mut self, n: usize) -> Self {
      self.quotas.max_entries = n;
      self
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
      type Staged = BTreeMap<String, BTreeMap<Vec<String>, Option<Vec<u8>>>>;
      fn visit(q: Quotas, st: &State, staged: &mut Staged, acc: &mut (isize, isize, Option<Url>), tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
        for (k, v) in tree {
          let url = if crate::is_url(k) {
            let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
            crate::assert_location(&u)?;
            u
          } else {
            resolve_path(k.as_str(), Some(base))?
          };
          let (loc, is_file) = (locate(url, q)?, matches!(v, MemoryTree::File(_)));
          acc.2.get_or_insert_with(|| loc.url.clone());
          let lookup = |staged: &Staged, r: &str, s: &[String]| {
            staged
              .get(r)
              .and_then(|m| m.get(s))
              .map(|v| v.as_ref().map(Vec::len))
              .or_else(|| st.get(r, s).map(|n| (!n.is_dir()).then(|| st.freed_if_replaced(n))))
              .or_else(|| s.is_empty().then_some(None))
          };
          for i in 1..loc.segs.len() + usize::from(!is_file) {
            match lookup(staged, &loc.root, &loc.segs[..i]) {
              Some(None) => {}
              Some(Some(_)) => return Err(not_dir_err(&loc.url)),
              None => {
                staged.entry(loc.root.clone()).or_default().insert(loc.segs[..i].to_vec(), None);
                acc.1 += 1;
              }
            }
          }
          match v {
            MemoryTree::File(data) => {
              loc.check_file(false)?;
              ensure(data.len() <= q.max_file, || fserr(FsErrorCode::Unknown, &loc.url, "exceeds max_file_bytes"))?;
              match lookup(staged, &loc.root, &loc.segs) {
                Some(None) => return Err(is_dir_err(&loc.url)),
                Some(Some(prev)) => acc.0 += data.len() as isize - prev as isize,
                None => (acc.0, acc.1) = (acc.0 + data.len() as isize, acc.1 + 1),
              }
              staged.entry(loc.root).or_default().insert(loc.segs, Some(data.clone()));
            }
            MemoryTree::Dir(children) => {
              if loc.segs.is_empty() {
                staged.entry(loc.root).or_default().entry(loc.segs).or_insert(None);
              }
              let mut sub = loc.url;
              ensure_trailing_slash(&mut sub);
              visit(q, st, staged, acc, children, &sub)?;
            }
          }
        }
        Ok(())
      }
      let (now, mut st) = (now_millis(), write(&self.state));
      let (mut staged, mut acc) = (Staged::new(), (0isize, 0isize, None::<Url>));
      visit(self.quotas, &st, &mut staged, &mut acc, tree, &base)?;
      let (bd, ed, first_url) = acc;
      st.check_quotas(self.quotas, bd, ed, None, first_url.as_ref().unwrap_or(&base))?;
      let (mut added_bytes, mut freed_bytes) = (0usize, 0usize);
      for (root, entries) in staged {
        for (segs, data) in entries {
          match data {
            Some(bytes) => {
              added_bytes += bytes.len();
              let ver = st.next_version();
              let ino = st.alloc_file(bytes, now, 0o644, ver);
              if let Some(old) = st.root_mut(&root, now).insert_at(&segs, Node::file(ino), now) {
                freed_bytes += st.unlink_node(&old).0;
              }
            }
            None => {
              let r = st.root_mut(&root, now);
              if !segs.is_empty() && r.get(&segs).is_none() {
                r.insert_at(&segs, Node::dir(now), now);
              }
            }
          }
        }
      }
      st.apply_delta(added_bytes as isize - freed_bytes as isize, ed);
      Ok(())
    }
    fn with_write<T>(&self, f: impl FnOnce(&mut State) -> FsResult<(T, Notes)>) -> FsResult<T> {
      let (val, notes) = f(&mut write(&self.state))?;
      notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
      Ok(val)
    }
    fn read_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &State) -> FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
      ready_fut(locate(url, self.quotas).and_then(|loc| f(loc, &read(&self.state))))
    }
    fn write_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &mut State) -> FsResult<(T, Notes)>) -> BoxFuture<'a, FsResult<T>> {
      ready_fut(locate(url, self.quotas).and_then(|loc| self.with_write(|st| f(loc, st))))
    }
    fn mutate_meta(&self, url: Url, use_ev_url: bool, f: impl FnOnce(&mut i64, &mut u32)) -> FsResult<()> {
      let loc = locate(url, self.quotas)?;
      self.with_write(|st| {
        let (segs, is_d, file_ino) = {
          let (segs, node) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW, self.quotas)?;
          let node = node.ok_or_else(|| not_found(&loc.url))?;
          let is_d = node.is_dir();
          ensure(!(loc.trail && !is_d), || not_dir_err(&loc.url))?;
          (segs.into_owned(), is_d, if let NodeKind::File(ino) = node.kind { Some(ino) } else { None })
        };
        if let Some(ino) = file_ino {
          let ver = st.next_version();
          if let Some(inode) = st.inodes.get_mut(&ino) {
            f(&mut inode.mtime, &mut inode.mode);
            inode.version = ver;
          }
        } else if let Some(node) = st.get_mut(&loc.root, &segs) {
          f(&mut node.mtime, &mut node.mode);
        }
        let ev_url;
        let notes = if is_d {
          Vec::new()
        } else {
          let u = if use_ev_url {
            ev_url = loc.ev_url(&segs);
            &ev_url
          } else {
            &loc.url
          };
          notify(st, &loc.root, &segs, u, WatchEventKind::Modify)
        };
        Ok(((), notes))
      })
    }
    fn prev_file_info(st: &State, node: Option<&Node>) -> Option<(Option<u64>, usize, usize)> {
      node.map(|n| match &n.kind {
        NodeKind::File(ino) => (Some(*ino), st.inodes[ino].data.len(), st.inodes[ino].nlink),
        NodeKind::Symlink(t) => (None, t.len(), 1),
        NodeKind::Dir(_) => (None, 0, 1),
      })
    }
    fn commit_file(
      &self, st: &mut State, loc: &Loc, segs: &[String], prev_kind: Option<(Option<u64>, usize, usize)>, data: Vec<u8>, (mode, append, atomic): (u32, bool, bool),
    ) -> FsResult<(String, Notes)> {
      let now = now_millis();
      let created = prev_kind.is_none();
      let in_place_ino = (!atomic).then(|| prev_kind.and_then(|(ino, _, _)| ino)).flatten();
      let (new_len, bd) = match (in_place_ino, prev_kind) {
        (Some(_), Some((_, pb, _))) => {
          let nl = if append { pb.saturating_add(data.len()) } else { data.len() };
          (nl, nl as isize - pb as isize)
        }
        (None, Some((_, pb, nlink))) => {
          let freed = if nlink == 1 { pb } else { 0 };
          (data.len(), data.len() as isize - freed as isize)
        }
        (_, None) => (data.len(), data.len() as isize),
      };
      let ed = isize::from(created);
      st.check_quotas(self.quotas, bd, ed, Some(new_len), &loc.url)?;
      let ver = st.next_version();
      if let Some(ino) = in_place_ino
        && let Some(inode) = st.inodes.get_mut(&ino)
      {
        if append {
          inode.data.extend_from_slice(&data);
        } else {
          inode.data = data;
        }
        (inode.mtime, inode.mode, inode.version) = (now, mode, ver.clone());
      } else {
        let ino = st.alloc_file(data, now, mode, ver.clone());
        if let Some(old) = st.root_mut(&loc.root, now).insert_at(segs, Node::file(ino), now) {
          st.unlink_node(&old);
        }
      }
      st.apply_delta(bd, ed);
      let ev_u = loc.ev_url(segs);
      Ok((ver, notify(st, &loc.root, segs, &ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
    }
    fn stat_inner<'a>(&self, st: &State, loc: &'a Loc, follow: bool) -> FsResult<(Stats, Cow<'a, [String]>)> {
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok((Stats { entry_type: EntryType::Directory, size: 0, mtime_ms: now_millis(), mode: Some(0o755), version: None, dev: None, ino: None }, Cow::Borrowed(&[])));
      }
      let (segs, node) = st.resolve(&loc.root, &loc.segs, &loc.url, if follow || loc.trail { FOLLOW } else { NO_FOLLOW }, self.quotas)?;
      let node = node.ok_or_else(|| not_found(&loc.url))?;
      ensure(!(loc.trail && !node.is_dir()), || not_dir_err(&loc.url))?;
      Ok((node.stats(&st.inodes, self.dev), segs))
    }
    fn resolve_and_stat_one(&self, st: &State, url: Url, follow: bool) -> FsResult<ResolveAndStatResult> {
      let loc = locate(url, self.quotas)?;
      let (stats, segs) = self.stat_inner(st, &loc, follow)?;
      Ok(ResolveAndStatResult { stats, url: segs_to_url(&loc.root, &segs, loc.trail)? })
    }
  }

  impl FsProvider for MemoryFs {
    fn capabilities(&self) -> Capabilities {
      Self::FULL_CAPABILITIES
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps::ALL
    }
    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      Some(locate(url.clone(), self.quotas).and_then(|loc| {
        let st = read(&self.state);
        let (s, _) = st.resolve(&loc.root, &loc.segs, &loc.url, DEEP, self.quotas)?;
        segs_to_url(&loc.root, &s, loc.trail)
      }))
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.read_op(url, |loc, st| {
        let (segs, node) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW_MISS, self.quotas)?;
        ensure(!(loc.trail && !segs.is_empty() && node.is_some_and(|n| !n.is_dir())), || not_dir_err(&loc.url))?;
        Ok(RealpathResult { url: segs_to_url(&loc.root, &segs, loc.trail)? })
      })
    }
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
      let (loc, filter) = (locate(watcher.url().clone(), self.quotas)?, watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?);
      let (root, prefix, state) = (loc.root, loc.segs, Arc::clone(&self.state));
      let id = {
        let mut st = write(&self.state);
        let id = st.next_sub;
        st.next_sub += 1;
        st.subs.entry(root.clone()).or_default().entry(prefix.clone()).or_default().push(Sub { id, watcher: Arc::downgrade(&watcher), filter });
        id
      };
      watcher.emit_ready();
      Ok(Box::new(move || {
        let mut st = write(&state);
        if let Some(by_p) = st.subs.get_mut(&root) {
          if let Some(v) = by_p.get_mut(&prefix) {
            v.retain(|s| s.id != id);
            if v.is_empty() {
              by_p.remove(&prefix);
            }
          }
          if by_p.is_empty() {
            st.subs.remove(&root);
          }
        }
      }))
    }
    fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.read_op(url, |loc, st| {
        let has_im = opts.if_match.is_some();
        loc.check_file(has_im)?;
        let (_, node) = st
          .resolve(&loc.root, &loc.segs, &loc.url, FOLLOW, self.quotas)
          .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
        let node = node.ok_or_else(|| fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound }, &loc.url, "not found"))?;
        let NodeKind::File(ino) = node.kind else { return Err(fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory")) };
        let inode = &st.inodes[&ino];
        ensure(opts.if_match.as_ref().is_none_or(|exp| inode.version == *exp), || fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch"))?;
        let (from, to) = clamp_range(opts.start, opts.end, inode.data.len() as u64);
        Ok(ReadResult { stream: bytes_stream(inode.data[from as usize..to as usize].to_vec()), version: Some(inode.version.clone()) })
      })
    }
    fn write(&self, url: Url, mut body: ByteStream, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      Box::pin(async move {
        let (loc, has_im) = (locate(url, self.quotas)?, opts.if_match.is_some());
        loc.check_file(has_im)?;
        let mut incoming = Vec::new();
        while let Some(c) = body.next().await.transpose()? {
          ensure(incoming.len().saturating_add(c.len()) <= self.quotas.max_file, || fserr(FsErrorCode::Unknown, &loc.url, "exceeds max_file_bytes"))?;
          ensure(incoming.len().saturating_add(c.len()) <= self.quotas.max_total, || fserr(FsErrorCode::Unknown, &loc.url, "exceeds max_total_bytes"))?;
          if incoming.is_empty() {
            incoming = c;
          } else {
            incoming.extend_from_slice(&c);
          }
        }
        self.with_write(|st| {
          st.root_mut(&loc.root, now_millis());
          let (segs, prev_kind, mode) = {
            let (segs, prev) = st
              .resolve(&loc.root, &loc.segs, &loc.url, if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS }, self.quotas)
              .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
            ensure(!segs.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"))?;
            ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev, Some(Node { kind: NodeKind::File(ino), .. }) if st.inodes[ino].version == *exp)), || {
              fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch")
            })?;
            ensure(!(opts.exclusive && prev.is_some()), || exists_err(&loc.url))?;
            ensure(!prev.is_some_and(Node::is_dir), || is_dir_err(&loc.url))?;
            let prev_mode = prev.map(|p| match p.kind {
              NodeKind::File(ino) => st.inodes[&ino].mode,
              _ => p.mode,
            });
            let mode = opts.mode.or(prev_mode).unwrap_or(0o644) & 0o7777;
            (segs.into_owned(), Self::prev_file_info(st, prev), mode)
          };
          let (ver, notes) = self.commit_file(st, &loc, &segs, prev_kind, incoming, (mode, opts.append, opts.atomic))?;
          Ok((WriteResult { version: Some(ver) }, notes))
        })
      })
    }
    fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      self.copy_with(src, dest, CopyOptions::default(), ctx)
    }
    fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      self.write_op(src, |sl, st| {
        let dl = locate(dest, self.quotas)?;
        sl.check_file(false)?;
        dl.check_file(false)?;
        let s_ino = {
          let (_, sn) = st.resolve(&sl.root, &sl.segs, &sl.url, FOLLOW, self.quotas)?;
          let NodeKind::File(s_ino) = sn.ok_or_else(|| not_found(&sl.url))?.kind else { return Err(is_dir_err(&sl.url)) };
          s_ino
        };
        st.root_mut(&dl.root, now_millis());
        let (d_segs, prev_kind, same_ino) = {
          let (d_segs, prev) = st.resolve(&dl.root, &dl.segs, &dl.url, if opts.force { FOLLOW_MISS } else { NO_FOLLOW_MISS }, self.quotas)?;
          ensure(!d_segs.is_empty(), || is_dir_err(&dl.url))?;
          ensure(!prev.is_some_and(Node::is_dir), || is_dir_err(&dl.url))?;
          if !opts.force && prev.is_some() {
            return if opts.error_on_exist { Err(exists_err(&dl.url)) } else { Ok((0, Vec::new())) };
          }
          let same_ino = opts.force && matches!(prev, Some(Node { kind: NodeKind::File(d_ino), .. }) if *d_ino == s_ino);
          (d_segs.into_owned(), Self::prev_file_info(st, prev), same_ino)
        };
        let sf = &st.inodes[&s_ino];
        let len = sf.data.len() as u64;
        if same_ino {
          return Ok((len, Vec::new()));
        }
        let (data, mode) = (sf.data.clone(), sf.mode);
        Ok((len, self.commit_file(st, &dl, &d_segs, prev_kind, data, (mode, false, false))?.1))
      })
    }
    fn hard_link(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(src, |sl, st| {
        let dl = locate(dest, self.quotas)?;
        ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root hard_link"))?;
        sl.check_file(false)?;
        dl.check_file(false)?;
        let now = now_millis();
        st.root_mut(&sl.root, now);
        let (ino, d_segs) = {
          let (s_segs, src_node) = st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW, self.quotas)?;
          ensure(!s_segs.is_empty(), || is_dir_err(&sl.url))?;
          let ino = match src_node.ok_or_else(|| not_found(&sl.url))?.kind {
            NodeKind::File(ino) => ino,
            NodeKind::Dir(_) => return Err(is_dir_err(&sl.url)),
            NodeKind::Symlink(_) => return Err(FsError::not_supported(Some(sl.url), "cannot hard_link symlink")),
          };
          let (d_segs, dst_node) = st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS, self.quotas)?;
          ensure(!d_segs.is_empty(), || is_dir_err(&dl.url))?;
          ensure(dst_node.is_none(), || exists_err(&dl.url))?;
          (ino, d_segs.into_owned())
        };
        st.check_quotas(self.quotas, 0, 1, None, &dl.url)?;
        st.inodes.get_mut(&ino).ok_or_else(|| not_found(&sl.url))?.nlink += 1;
        st.root_mut(&dl.root, now).insert_at(&d_segs, Node::file(ino), now);
        st.apply_delta(0, 1);
        Ok(((), notify(st, &dl.root, &d_segs, &dl.url, WatchEventKind::Create)))
      })
    }
    fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(link, |loc, st| {
        loc.check_file(false)?;
        ensure(!target.is_empty() && target.len() <= Self::MAX_SYMLINK_TARGET_BYTES, || FsError::invalid_path(Some(loc.url.clone()), "invalid symlink target"))?;
        let now = now_millis();
        st.root_mut(&loc.root, now);
        let segs = {
          let (segs, existing) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS, self.quotas)?;
          ensure(!segs.is_empty(), || is_dir_err(&loc.url))?;
          ensure(existing.is_none(), || exists_err(&loc.url))?;
          segs.into_owned()
        };
        let bd = target.len() as isize;
        st.check_quotas(self.quotas, bd, 1, Some(target.len()), &loc.url)?;
        st.root_mut(&loc.root, now).insert_at(&segs, Node { kind: NodeKind::Symlink(target), mtime: now, mode: 0o777 }, now);
        st.apply_delta(bd, 1);
        Ok(((), notify(st, &loc.root, &segs, &loc.url, WatchEventKind::Create)))
      })
    }
    fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      self.read_op(url, |loc, st| {
        ensure(!loc.trail, || not_dir_err(&loc.url))?;
        let (_, node) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW, self.quotas)?;
        match &node.ok_or_else(|| not_found(&loc.url))?.kind {
          NodeKind::Symlink(t) => Ok(t.clone()),
          _ => Err(FsError::invalid_path(Some(loc.url.clone()), "not a symlink")),
        }
      })
    }
    fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, false, |_, m| *m = mode & 0o7777))
    }
    fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        loc.check_file(false)?;
        let new_len = usize::try_from(len).ok().filter(|&n| n <= self.quotas.max_file && isize::try_from(n).is_ok()).ok_or_else(|| fserr(FsErrorCode::Unknown, &loc.url, "exceeds max_file_bytes"))?;
        let (segs, ino) = {
          let (segs, node) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW, self.quotas)?;
          let NodeKind::File(ino) = node.ok_or_else(|| not_found(&loc.url))?.kind else {
            return Err(is_dir_err(&loc.url));
          };
          (segs.into_owned(), ino)
        };
        let bd = new_len as isize - st.inodes[&ino].data.len() as isize;
        st.check_quotas(self.quotas, bd, 0, Some(new_len), &loc.url)?;
        let (now, ver) = (now_millis(), st.next_version());
        if let Some(inode) = st.inodes.get_mut(&ino) {
          inode.data.resize(new_len, 0);
          (inode.mtime, inode.version) = (now, ver);
        }
        st.apply_delta(bd, 0);
        let ev_url = loc.ev_url(&segs);
        Ok(((), notify(st, &loc.root, &segs, &ev_url, WatchEventKind::Modify)))
      })
    }
    fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, true, |mt, _| times.modified_ms.into_iter().for_each(|m| *mt = m)))
    }
    fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(src, |sl, st| {
        let dl = locate(dest, self.quotas)?;
        ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
        ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
        let now = now_millis();
        let (s_segs, d_segs, src_dir, has_dst) = {
          let (s_segs, src_node) = st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW, self.quotas)?;
          let (d_segs, dst_node) = st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS, self.quotas)?;
          ensure(!s_segs.is_empty() && !d_segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
          let src_node = src_node.ok_or_else(|| not_found(&sl.url))?;
          let src_dir = src_node.is_dir();
          ensure(!((sl.trail || dl.trail) && !src_dir), || not_dir_err(if sl.trail { &sl.url } else { &dl.url }))?;
          if s_segs.as_ref() == d_segs.as_ref() {
            return Ok(((), Vec::new()));
          }
          ensure(!d_segs.starts_with(&s_segs), || FsError::invalid_path(Some(dl.url.clone()), "cannot rename into self"))?;
          if src_dir && d_segs.len() > s_segs.len() {
            ensure(d_segs.len() + src_node.subtree_max_depth() <= self.quotas.max_depth, || FsError::invalid_path(Some(dl.url.clone()), "depth exceeds max_path_depth"))?;
          }
          let has_dst = match dst_node {
            None => false,
            Some(dn) => {
              ensure(dn.is_dir() == src_dir, || fserr(if dn.is_dir() { FsErrorCode::IsADirectory } else { FsErrorCode::NotADirectory }, &dl.url, "type mismatch"))?;
              ensure(!matches!(&dn.kind, NodeKind::Dir(c) if !c.is_empty()), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
              true
            }
          };
          (s_segs.into_owned(), d_segs.into_owned(), src_dir, has_dst)
        };
        let has_subs = st.subs.contains_key(&sl.root);
        let (mut moved, mut old_dst) = (Vec::new(), None);
        {
          let tree = st.roots.get_mut(&sl.root).ok_or_else(|| not_found(&sl.url))?;
          if has_dst {
            old_dst = tree.remove_at(&d_segs, now);
          }
          if let Some(node) = tree.remove_at(&s_segs, now) {
            if src_dir && has_subs {
              node.collect_moved(&mut s_segs.clone(), &mut d_segs.clone(), &mut moved);
            }
            tree.insert_at(&d_segs, node, now);
          }
        }
        if let Some(old) = old_dst {
          let (b, e) = st.unlink_node(&old);
          st.apply_delta(-(b as isize), -(e as isize));
        }
        if !has_subs {
          return Ok(((), Vec::new()));
        }
        let mut notes = if src_dir {
          notify_subtree(st, &sl.root, moved.iter().map(|(o, _, d)| (o.as_slice(), *d)), &s_segs, &sl.url, WatchEventKind::Remove, WatchEventKind::RemoveDir)
        } else {
          notify(st, &sl.root, &s_segs, &sl.url, WatchEventKind::Remove)
        };
        notes.extend(if src_dir {
          notify_subtree(st, &dl.root, moved.iter().map(|(_, n, d)| (n.as_slice(), *d)), &d_segs, &dl.url, WatchEventKind::Create, WatchEventKind::CreateDir)
        } else {
          notify(st, &dl.root, &d_segs, &dl.url, if has_dst { WatchEventKind::Modify } else { WatchEventKind::Create })
        });
        Ok(((), notes))
      })
    }
    fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
        let now = now_millis();
        let (segs, dir) = {
          let (segs, node) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW, self.quotas)?;
          ensure(!segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
          let node = node.ok_or_else(|| not_found(&loc.url))?;
          let (dir, non_empty) = (node.is_dir(), matches!(&node.kind, NodeKind::Dir(c) if !c.is_empty()));
          ensure(!(loc.trail && !dir), || not_dir_err(&loc.url))?;
          ensure(!(dir && !recursive && non_empty), || fserr(FsErrorCode::DirectoryNotEmpty, &loc.url, "dir not empty"))?;
          (segs.into_owned(), dir)
        };
        let has_subs = st.subs.contains_key(&loc.root);
        let mut removed = Vec::new();
        let old = st.roots.get_mut(&loc.root).ok_or_else(|| not_found(&loc.url))?.remove_at(&segs, now);
        if let Some(old) = old {
          if dir && recursive && has_subs {
            old.collect_postorder(&mut segs.clone(), &mut removed);
          }
          let (b, e) = st.unlink_node(&old);
          st.apply_delta(-(b as isize), -(e as isize));
        }
        if !has_subs {
          return Ok(((), Vec::new()));
        }
        let notes = if dir && recursive {
          notify_subtree(st, &loc.root, removed.iter().map(|(k, d)| (k.as_slice(), *d)), &segs, &loc.url, WatchEventKind::Remove, WatchEventKind::RemoveDir)
        } else {
          notify(st, &loc.root, &segs, &loc.url, if dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })
        };
        Ok(((), notes))
      })
    }
    fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.read_op(url, |loc, st| self.stat_inner(st, &loc, follow).map(|(s, _)| s))
    }
    fn resolve_and_stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      let st = read(&self.state);
      ready_fut(self.resolve_and_stat_one(&st, url, follow))
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, _ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
      let st = read(&self.state);
      Box::pin(std::future::ready(urls.iter().map(|u| self.resolve_and_stat_one(&st, u.clone(), opts.follow)).collect()))
    }
    fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.read_op(url, |loc, st| {
        if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
          return Ok(Box::pin(stream::empty()) as DirEntryStream);
        }
        let (_, node) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW, self.quotas)?;
        let NodeKind::Dir(children) = &node.ok_or_else(|| not_found(&loc.url))?.kind else {
          return Err(not_dir_err(&loc.url));
        };
        let entries: Vec<_> = children.iter().map(|(name, n)| Ok(DirEntry { name: name.clone(), entry_type: n.entry_type() })).collect();
        Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
      })
    }
    fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        let now = now_millis();
        st.root_mut(&loc.root, now);
        if loc.segs.is_empty() {
          return if recursive { Ok(((), Vec::new())) } else { Err(exists_err(&loc.url)) };
        }
        let (segs, base_len, tail) = if !recursive {
          let (segs, existing) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS, self.quotas)?;
          ensure(existing.is_none(), || exists_err(&loc.url))?;
          let segs = segs.into_owned();
          let Some((leaf, par)) = segs.split_last() else { return Err(exists_err(&loc.url)) };
          let (base_len, leaf) = (par.len(), leaf.clone());
          (segs, base_len, vec![leaf])
        } else {
          let (mut cur, mut tail) = (Vec::with_capacity(loc.segs.len()), Vec::new());
          let mut cur_node = st.roots.get(&loc.root);
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            ensure(cur.len() < self.quotas.max_depth, || FsError::invalid_path(Some(loc.url.clone()), "path too deep"))?;
            let Some(cn) = cur_node else {
              cur.push(seg.clone());
              tail.push(seg.clone());
              continue;
            };
            let child = match &cn.kind {
              NodeKind::Dir(ch) => ch.get(seg),
              _ => return Err(not_dir_err(&loc.url)),
            };
            match child {
              Some(Node { kind: NodeKind::Symlink(_), .. }) => {
                cur.push(seg.clone());
                let (res, target) = st.resolve(&loc.root, &cur, &loc.url, FOLLOW, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound { exists_err(&loc.url) } else { e })?;
                let res = res.into_owned();
                match target {
                  Some(t) if t.is_dir() && is_last => return Ok(((), Vec::new())),
                  Some(t) if t.is_dir() => {
                    cur = res;
                    cur_node = Some(t);
                  }
                  Some(_) => return Err(fserr(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url, "not a directory")),
                  None => return Err(exists_err(&loc.url)),
                }
              }
              Some(n) if is_last => return if n.is_dir() { Ok(((), Vec::new())) } else { Err(exists_err(&loc.url)) },
              Some(n) if n.is_dir() => {
                cur.push(seg.clone());
                cur_node = Some(n);
              }
              Some(_) => return Err(not_dir_err(&loc.url)),
              None => {
                cur.push(seg.clone());
                tail.push(seg.clone());
                cur_node = None;
              }
            }
          }
          let base_len = cur.len().saturating_sub(tail.len());
          (cur, base_len, tail)
        };
        let ed = tail.len() as isize;
        st.check_quotas(self.quotas, 0, ed, None, &loc.url)?;
        if let Some(mut dir) = st.root_mut(&loc.root, now).get_mut(&segs[..base_len]) {
          for seg in tail {
            dir.mtime = now;
            let NodeKind::Dir(ch) = &mut dir.kind else { break };
            dir = ch.entry(seg).or_insert_with(|| Node::dir(now));
          }
        }
        st.apply_delta(0, ed);
        let ev_url = loc.ev_url(&segs);
        Ok(((), notify(st, &loc.root, &segs, &ev_url, WatchEventKind::CreateDir)))
      })
    }
  }
}
