//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`) for Cordis.

pub mod env;
#[cfg(any(not(target_arch = "wasm32"), feature = "local"))]
pub mod local;

pub use entry::{
  CopyOptions, DirEntry, EntryType, FileTimes, MkdirOptions, ReadOptions, ReaddirEntry, RealpathResult, RemoveOptions, ResolveAndStatResult, StatOptions, Stats, TransferOptions, VersionedText,
  WalkEntry, WalkOptions, WriteOptions, WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
pub use glob::{GlobError, GlobMatcher, GlobPattern};
pub use intercept::{FsIntercept, FsInterceptRule, FsPermissionSet, FsPolicy};
#[cfg(feature = "local")]
pub use local::LocalFs;
#[cfg(not(target_arch = "wasm32"))]
pub use local::confine::{
  ConfineError, canonicalize_confined, canonicalize_under_canon_root, ensure_parent, has_traversal_or_abs, non_empty_parent, normalize_confined_rel_path, parent_dir_or_dot, read_bounded_bytes,
  read_bounded_bytes_async, read_bounded_bytes_display, read_bounded_bytes_in_dir, read_bounded_bytes_nofollow, read_bounded_string, read_bounded_string_async, read_bounded_string_display,
  read_bounded_string_in_dir, read_bounded_string_nofollow, resolve_relative_path,
};
#[cfg(not(target_arch = "wasm32"))]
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
  lock::{lock, read, write},
  sleep_ms,
};
use futures_util::{
  Stream, StreamExt,
  stream::{self, BoxStream},
};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque, hash_map::RandomState};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::sync::{
  Arc, Mutex, RwLock, Weak,
  atomic::{AtomicU64, Ordering},
};
use std::{
  future::Future,
  ops::Bound,
  path::{Path, PathBuf},
  pin::Pin,
  task::{Context, Poll},
};
use url::Url;

const ATOMIC_TEMP_ATTEMPTS: usize = 16;
const ATOMIC_RENAME_RETRIES: usize = 10;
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
fn strip_to_dir(url: &mut Url) {
  url.set_query(None);
  url.set_fragment(None);
  ensure_trailing_slash(url);
}
fn ensure_trailing_slash(url: &mut Url) {
  if !url.path().ends_with('/') {
    let p = format!("{}/", url.path());
    url.set_path(&p);
  }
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
  ensure(!(opts.exclusive && opts.if_match.is_some()), || fserr(FsErrorCode::InvalidPath, url, "cannot combine exclusive and ifMatch"))?;
  ensure(!(opts.atomic && opts.append), || fserr(FsErrorCode::InvalidPath, url, "cannot combine atomic and append"))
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
      if let Some(u) = &self.url { write!(f, "FsError({}, {}): {}", self.code, u, self.message) } else { write!(f, "FsError({}): {}", self.code, self.message) }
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
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct CopyOptions {
    pub recursive: bool,
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct WriteOptions {
    pub exclusive: bool,
    pub mode: Option<u32>,
    pub atomic: bool,
    pub if_match: Option<String>,
    #[serde(default)]
    pub append: bool,
    #[serde(default)]
    pub sync: bool,
  }
  pub type TransferOptions = WriteOptions;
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
  let (mut out, mut p) = (base.clone(), base.path().trim_end_matches('/').to_owned());
  segs.iter().for_each(|s| p.extend(["/", s.as_str()]));
  if (trailing && !p.ends_with('/')) || p.is_empty() {
    p.push('/');
  }
  out.set_path(&p);
  out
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
pub fn encode_name(name: &str) -> String {
  utf8_percent_encode(name, NAME_ENCODE_SET).to_string()
}
pub fn decode_percent_strict_result(input: &str) -> Result<String, &'static str> {
  let (b, mut i) = (input.as_bytes(), 0);
  while let Some(rel) = b[i..].iter().position(|&c| c == b'%') {
    let p = i + rel;
    if !b.get(p + 1).is_some_and(u8::is_ascii_hexdigit) || !b.get(p + 2).is_some_and(u8::is_ascii_hexdigit) {
      return Err("malformed percent-encoding");
    }
    i = p + 3;
  }
  percent_decode_str(input).decode_utf8().map(Cow::into_owned).map_err(|_| "invalid UTF-8")
}
pub fn decode_percent_strict(input: &str) -> Option<String> {
  decode_percent_strict_result(input).ok()
}
fn to_segments(names: &[&str], prefix: &str, base: &Url) -> Vec<String> {
  let mut segs: Vec<String> = Vec::new();
  for &n in names.iter().filter(|&&n| !n.is_empty() && n != ".") {
    let (mut enc, b) = (encode_name(n), n.as_bytes());
    if base.scheme() == "file"
      && b.len() == 2
      && b[0].is_ascii_alphabetic()
      && b[1] == b'|'
      && (segs.is_empty() || segs.last().map(String::as_str) == Some(".."))
      && base.join(&format!("{prefix}{}{}{n}", segs.join("/"), if segs.is_empty() { "" } else { "/" })).is_ok_and(|u| u.path() == format!("/{}:", &n[..1]))
    {
      enc = format!("{}%7C", &n[..1]);
    }
    segs.push(enc);
  }
  segs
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
      let reference = match &input {
        PathInput::Path(s) => {
          let (mut p, b) = (s.as_str(), s.as_bytes());
          let pref: String = if b.len() >= 3 && matches!(b[0], b'/' | b'\\') && matches!(b[1], b'/' | b'\\') && !matches!(b[2], b'/' | b'\\') {
            let (rest, end) = (&p[2..], p[2..].find(['/', '\\']).unwrap_or(p.len() - 2));
            p = &rest[end..];
            format!("//{}/", &rest[..end])
          } else if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\') {
            (if dir.scheme() == "file" { "///" } else { "/" }).into()
          } else if p.starts_with(['/', '\\']) {
            "/".into()
          } else {
            "./".into()
          };
          let names: Vec<&str> = p.split(['/', '\\']).collect();
          let segs = to_segments(&names, &pref, &dir);
          let is_d = !segs.is_empty() && matches!(names.last().copied().unwrap_or(""), "" | "." | "..");
          format!("{pref}{}{}", segs.join("/"), if is_d { "/" } else { "" })
        }
        PathInput::Segments(ns) => format!("./{}", to_segments(&ns.iter().map(String::as_str).collect::<Vec<_>>(), "./", &dir).join("/")),
        PathInput::Url(_) => unreachable!(),
      };
      dir.join(&reference).map_err(|e| bad("join failed", &input).with_cause(e))
    }
  }
}
pub fn assert_location(url: &Url) -> FsResult<()> {
  let href = url.as_str();
  if !url.path().starts_with('/') && !href.starts_with(&format!("{}://", url.scheme())) {
    return Ok(());
  }
  ensure(url.query().is_none() && url.fragment().is_none() && !href.ends_with(['?', '#']), || inv_path(url, format!("query/fragment disallowed: {href}")))?;
  url.path().split('/').try_for_each(|seg| {
    ensure(!seg.to_ascii_lowercase().contains("%2f"), || inv_path(url, format!("encoded '/' disallowed: {href}")))?;
    percent_decode_segment(seg, url).map(|_| ())
  })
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
    let name = next_temp_name(&leaf);
    let cand = url.join(&name).map_err(|e| not_sup(url, format!("cannot stage beside {url}")).with_cause(e))?;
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
    DirEntry, FileTimes, FsError, FsPolicy, FsResult, ReadOptions, RealpathResult, ResolveAndStatResult, StatOptions, Stats, TransferOptions, WatchDisposer, Watcher, WriteResult,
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
  pub struct Capabilities {
    pub range: Option<RangeCapability>,
    pub atomic: bool,
    pub exclusive: bool,
    pub conditional: ConditionalCapabilities,
    #[serde(default)]
    pub append: bool,
    #[serde(default)]
    pub local_confinement: bool,
  }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    #[serde(default)]
    pub set_permissions: bool,
    #[serde(default)]
    pub copy: bool,
    #[serde(default)]
    pub symlink: bool,
    #[serde(default)]
    pub read_link: bool,
    #[serde(default)]
    pub truncate: bool,
    #[serde(default)]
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
      truncate: true,
      set_times: true,
    };
    pub const WITHOUT_SYMLINKS: Self = Self { realpath: false, symlink: false, read_link: false, ..Self::ALL };
  }
  fn unsup<T: Send + 'static>(url: Url, op: &'static str) -> BoxFuture<'static, FsResult<T>> {
    Box::pin(async move { Err(FsError::not_supported(Some(url), format!("provider does not support {op}()"))) })
  }
  pub trait FsProvider: Send + Sync {
    fn capabilities(&self) -> Capabilities {
      Capabilities::default()
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps::default()
    }
    fn read(&self, url: Url, _o: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      unsup(url, "read")
    }
    fn write(&self, url: Url, _b: ByteStream, _o: TransferOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      unsup(url, "write")
    }
    fn rename(&self, src: Url, _d: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      unsup(src, "rename")
    }
    fn remove(&self, url: Url, _r: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      unsup(url, "remove")
    }
    fn stat(&self, url: Url, _f: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      unsup(url, "stat")
    }
    fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      unsup(url, "readdir")
    }
    fn mkdir(&self, url: Url, _r: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      unsup(url, "mkdir")
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      unsup(url, "realpath")
    }
    fn set_permissions(&self, url: Url, _m: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      unsup(url, "set_permissions")
    }
    fn copy(&self, src: Url, _d: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      unsup(src, "copy")
    }
    fn symlink(&self, _t: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      unsup(link, "symlink")
    }
    fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      unsup(url, "read_link")
    }
    fn truncate(&self, url: Url, _len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      unsup(url, "truncate")
    }
    fn set_times(&self, url: Url, _times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      unsup(url, "set_times")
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
  fn new(fs: Fs, url: Url) -> Self {
    Self { fs, url, range: None }
  }
  pub fn url(&self) -> &Url {
    &self.url
  }
  pub fn name(&self) -> String {
    decoded_leaf(&self.url, true)
  }
  pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
    Self { fs: self.fs.clone(), url: self.url.clone(), range: Some((start, end)) }
  }
  #[inline]
  pub fn stream(&self) -> FsResult<ByteStream> {
    self.stream_with(None)
  }
  pub fn stream_with(&self, if_match: Option<String>) -> FsResult<ByteStream> {
    self.fs.read_stream(&self.url, self.range, if_match)
  }
  #[inline]
  pub async fn bytes(&self) -> FsResult<Vec<u8>> {
    self.bytes_with(None).await
  }
  pub async fn bytes_with(&self, if_match: Option<String>) -> FsResult<Vec<u8>> {
    collect_stream(self.stream_with(if_match)?).await
  }
  #[inline]
  pub async fn text(&self) -> FsResult<String> {
    self.text_with(None).await
  }
  pub async fn text_with(&self, if_match: Option<String>) -> FsResult<String> {
    Ok(decode_utf8_strip_bom(self.bytes_with(if_match).await?))
  }
  #[inline]
  pub async fn text_with_version(&self) -> FsResult<VersionedText> {
    self.text_with_version_with(None).await
  }
  pub async fn text_with_version_with(&self, if_match: Option<String>) -> FsResult<VersionedText> {
    let r = self.fs.open_read(&self.url, self.range, if_match)?.await?;
    Ok(VersionedText { text: decode_utf8_strip_bom(collect_stream(r.stream).await?), version: r.version })
  }
  fn reject_slice(&self, action: &str) -> FsResult<()> {
    ensure(self.range.is_none(), || inv_path(&self.url, format!("cannot {action} a slice")))
  }
  #[inline]
  pub async fn write(&self, data: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.write_with(data, WriteOptions::default()).await
  }
  pub async fn write_with(&self, data: impl Into<WriteSource>, opts: WriteOptions) -> FsResult<WriteResult> {
    self.reject_slice("write")?;
    self.fs.write_source(&self.url, data.into(), opts).await
  }
  #[inline]
  pub async fn append(&self, data: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.append_with(data, WriteOptions::default()).await
  }
  pub async fn append_with(&self, data: impl Into<WriteSource>, mut opts: WriteOptions) -> FsResult<WriteResult> {
    self.reject_slice("append to")?;
    opts.append = true;
    self.fs.write_source(&self.url, data.into(), opts).await
  }
  pub async fn set_permissions(&self, mode: u32) -> FsResult<()> {
    self.fs.set_permissions(self.url.clone(), mode).await
  }
  pub async fn truncate(&self, len: u64) -> FsResult<()> {
    self.reject_slice("truncate")?;
    self.fs.truncate(self.url.clone(), len).await
  }
  pub async fn set_times(&self, times: FileTimes) -> FsResult<()> {
    self.fs.set_times(self.url.clone(), times).await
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
          let (mut out, mut seen) = (Vec::<FsInterceptRule>::new(), HashMap::<String, usize>::new());
          for r in &rb {
            merge_rule(&mut out, &mut seen, r.prefix.clone(), r.permissions & idx_a.ancestors_perms(&r.prefix), true);
          }
          for r in &la {
            merge_rule(&mut out, &mut seen, r.prefix.clone(), r.permissions & idx_b.ancestors_perms(&r.prefix), true);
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
    let (mut norm, mut seen) = (Vec::<FsInterceptRule>::with_capacity(raw.len()), HashMap::<String, usize>::with_capacity(raw.len()));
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
  fn url_segments(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once(':')?;
    Some(if let Some(after) = rest.strip_prefix("//") {
      after.find('/').map_or((scheme, rest, ""), |s| (scheme, &rest[..2 + s], after[s + 1..].trim_end_matches('/')))
    } else if let Some(after) = rest.strip_prefix('/') {
      (scheme, "/", after.trim_end_matches('/'))
    } else {
      (scheme, "", rest.trim_end_matches('/'))
    })
  }
  fn trie_segs<'a>(root_seg: &'a str, tail: &'a str) -> impl Iterator<Item = &'a str> {
    (!root_seg.is_empty()).then_some(root_seg).into_iter().chain((!tail.is_empty()).then(|| tail.split('/')).into_iter().flatten())
  }
  #[derive(Debug, Clone, Default)]
  struct PolicyNode {
    perms: FsPermissionSet,
    prefix: Option<String>,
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
        if store_key {
          node.prefix.get_or_insert_with(|| trim_prefix_key(prefix).to_owned());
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
      let Some((sc, root_seg, tail)) = url_segments(prefix) else {
        return self.catch_all;
      };
      let mut g = self.base_perms(sc);
      let Some(mut node) = self.prefixes.get(sc) else {
        return g;
      };
      for seg in trie_segs(root_seg, tail) {
        let Some(next) = node.children.get(seg) else {
          break;
        };
        node = next;
        g |= node.perms;
      }
      g
    }
    fn match_trie(&self, url: &Url, req: FsPermissionSet) -> Option<&str> {
      let (mut g, mut node, (_, root_seg, tail)) = (self.base_perms(url.scheme()), self.prefixes.get(url.scheme())?, url_segments(url.as_str())?);
      for seg in trie_segs(root_seg, tail) {
        node = node.children.get(seg)?;
        if !node.perms.is_empty()
          && let Some(prefix) = node.prefix.as_deref()
        {
          g |= node.perms;
          if g.contains(req) {
            return Some(prefix);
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
      self.requires_local_confinement(url, req).then(|| self.index.match_trie(url, req)).flatten().and_then(|p| Url::parse(p).ok())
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
      let id = match self.waker_id {
        Some(id) => id,
        None => {
          st.next_id += 1;
          let id = st.next_id;
          self.waker_id = Some(id);
          id
        }
      };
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
    fn swap_slot(&self, v: Option<WatchDisposer>, slot: fn(&mut State) -> &mut Option<WatchDisposer>) -> Option<WatchDisposer> {
      let mut s = write(&self.state);
      if s.closed { v } else { std::mem::replace(slot(&mut s), v) }
    }
    pub(super) fn set_disposer(&self, d: Option<WatchDisposer>) -> Option<WatchDisposer> {
      self.swap_slot(d, |s| &mut s.disposer)
    }
    pub(super) fn set_unregister(&self, u: Option<WatchDisposer>) -> Option<WatchDisposer> {
      self.swap_slot(u, |s| &mut s.unregister)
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
        s.next_id += 1;
        let id = s.next_id;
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
    pub fn emit_change(&self, url: Url) {
      self.emit_event(WatchEvent { url, kind: WatchEventKind::Any });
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
      (
        Box::new(move || {
          if let Some(w) = weak.upgrade() {
            drop(write(&w.state).hooks.remove(&id));
          }
        }),
        ready,
      )
    }
    fn collect_hooks<T>(hooks: &HashMap<u64, Hook>, pick: impl Fn(&Hook) -> Option<T>) -> Vec<T> {
      hooks.values().filter_map(pick).collect()
    }
    fn dispatch_cloned<T: Clone>(listeners: &[Arc<dyn Fn(T) + Send + Sync>], value: T) {
      if let Some((last, rest)) = listeners.split_last() {
        rest.iter().for_each(|l| l(value.clone()));
        last(value);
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
        if s.closed {
          return;
        }
        (
          Self::collect_hooks(&s.hooks, |h| if let Hook::Event(f) = h { Some(Arc::clone(f)) } else { None }),
          if ev.is_file() { Self::collect_hooks(&s.hooks, |h| if let Hook::Change(f) = h { Some(Arc::clone(f)) } else { None }) } else { Vec::new() },
          Self::collect_hooks(&s.hooks, |h| if let Hook::Stream(st) = h { Some(Arc::clone(st)) } else { None }),
        )
      };
      for st in &streams {
        let waker = {
          let mut guard = lock(st);
          if guard.closed {
            None
          } else {
            if guard.queue.len() >= guard.capacity {
              guard.queue.pop_front();
              guard.overflow = true;
            }
            guard.queue.push_back(ev.clone());
            guard.waker.take()
          }
        };
        if let Some(w) = waker {
          w.wake();
        }
      }
      if chs.is_empty() {
        Self::dispatch_cloned(&evs, ev);
      } else {
        Self::dispatch_cloned(&evs, ev.clone());
        Self::dispatch_cloned(&chs, ev.url);
      }
    }
    pub fn emit_ready(&self) {
      let (ls, wakers) = {
        let mut s = write(&self.state);
        if s.closed || s.ready {
          return;
        }
        s.ready = true;
        (Self::collect_hooks(&s.hooks, |h| if let Hook::Ready(f) = h { Some(Arc::clone(f)) } else { None }), s.ready_wakers.drain().map(|(_, w)| w).collect::<Vec<_>>())
      };
      wakers.into_iter().for_each(Waker::wake);
      ls.into_iter().for_each(|l| l());
    }
    pub fn emit_error(&self, err: FsError) {
      let ls = {
        let s = read(&self.state);
        if s.closed {
          return;
        }
        Self::collect_hooks(&s.hooks, |h| if let Hook::Error(f) = h { Some(Arc::clone(f)) } else { None })
      };
      Self::dispatch_cloned(&ls, err);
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
          let mut guard = lock(&st);
          guard.closed = true;
          if let Some(w) = guard.waker.take() {
            stream_wakers.push(w);
          }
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
  const MAX_DESCENT_PLANS: usize = 32;
  type Bracket = (Vec<(char, char)>, bool, usize, bool);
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
  struct SegmentPlan {
    segs: Vec<CompiledGlob>,
    has_globstar: bool,
  }
  impl SegmentPlan {
    fn matches_under(&self, dir_rel: &str) -> bool {
      if self.has_globstar && self.segs.is_empty() {
        return true;
      }
      let mut d_it = dir_rel.split('/');
      for pseg in &self.segs {
        let Some(dseg) = d_it.next() else {
          return true;
        };
        if !pseg.matches(dseg) {
          return false;
        }
      }
      self.has_globstar
    }
  }
  #[derive(Debug, Clone)]
  enum DescentPlan {
    Always,
    Plans(Vec<SegmentPlan>),
  }
  impl DescentPlan {
    fn compile(raw: &str, braces: bool) -> Self {
      let mut plans = Vec::new();
      if !Self::collect(raw, braces, 0, &mut plans) {
        return Self::Always;
      }
      Self::Plans(plans)
    }
    fn collect(raw: &str, braces: bool, depth: usize, out: &mut Vec<SegmentPlan>) -> bool {
      let segs = split_top_segments(raw, braces);
      if braces
        && let Some(pos) = segs.iter().position(|seg| seg.contains('{') && (seg.contains('/') || seg.contains("**")))
        && let Some(bi) = segs[pos].find('{')
        && let Some((alts, blen)) = find_brace(&segs[pos][bi..])
      {
        if depth >= 4 || out.len().saturating_add(alts.len()) > MAX_DESCENT_PLANS {
          return false;
        }
        let (pre, suf) = (&segs[pos][..bi], &segs[pos][bi + blen..]);
        for a in alts {
          let mut replaced = segs.clone();
          let expanded = format!("{pre}{a}{suf}");
          replaced[pos] = &expanded;
          if !Self::collect(&replaced.join("/"), braces, depth + 1, out) {
            return false;
          }
        }
        return true;
      }
      if out.len() >= MAX_DESCENT_PLANS {
        return false;
      }
      let (prefix, has_globstar) = match segs.iter().position(|&s| s == "**") {
        Some(0) => return false,
        Some(ds) => (&segs[..ds], true),
        None => (segs.as_slice(), false),
      };
      let mut compiled = Vec::with_capacity(prefix.len());
      for &s in prefix {
        match CompiledGlob::compile_segment(s, braces) {
          Some(seg) => compiled.push(seg),
          None => return false,
        }
      }
      out.push(SegmentPlan { segs: compiled, has_globstar });
      true
    }
    fn can_match_under(&self, dir_rel: &str) -> bool {
      match self {
        Self::Always => true,
        Self::Plans(plans) => plans.iter().any(|p| p.matches_under(dir_rel)),
      }
    }
  }

  #[derive(Debug, Clone)]
  enum CompiledGlob {
    Never,
    Lit(String),
    Pattern { raw: String, braces: bool, fg: Option<String>, fg_prefix_len: Option<usize>, descent: DescentPlan, has_char_wild: bool, trailing_slash: bool },
  }
  impl CompiledGlob {
    fn compile_segment(seg: &str, braces: bool) -> Option<Self> {
      if let Some(lit) = as_literal(seg, braces) {
        return Some(Self::Lit(lit));
      }
      let mut cost = 0usize;
      let mut flags = (false, false);
      scan_pat(seg, seg, braces, 0, &mut cost, MAX_EXPANDED, &mut flags).ok()?;
      if flags.1 {
        return Some(Self::Never);
      }
      let fg = prepare_fast_glob(seg, braces);
      Some(Self::Pattern { raw: seg.to_owned(), braces, fg, fg_prefix_len: None, descent: DescentPlan::Always, has_char_wild: flags.0, trailing_slash: false })
    }
    fn compile(raw: &str, orig: &str, braces: bool, cost: &mut usize, cap: usize) -> Result<Self, GlobError> {
      if braces {
        check_brace_depth(raw, orig)?;
      }
      let norm = normalize_leading(raw, braces);
      if let Some(lit) = as_literal(&norm, braces) {
        return Ok(Self::Lit(lit));
      }
      let mut flags = (false, false);
      scan_pat(&norm, orig, braces, 0, cost, cap, &mut flags)?;
      let (wild, dangling) = flags;
      if dangling {
        return Ok(Self::Never);
      }
      let fg = prepare_fast_glob(&norm, braces);
      let fg_prefix_len = fg.as_deref().and_then(|s| {
        let mut pre = s.strip_suffix("/**").filter(|p| p.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0)?;
        while let Some(next) = pre.strip_suffix("/**") {
          pre = next;
        }
        Some(pre.len())
      });
      let descent = DescentPlan::compile(&norm, braces);
      let trailing_slash = pattern_ends_with_slash(&norm, braces);
      Ok(Self::Pattern { raw: norm, braces, fg, fg_prefix_len, descent, has_char_wild: wild, trailing_slash })
    }
    fn has_trailing_slash(&self) -> bool {
      matches!(self, Self::Pattern { trailing_slash: true, .. })
    }
    fn matches(&self, path: &str) -> bool {
      match self {
        Self::Never => false,
        Self::Lit(l) => l == path,
        Self::Pattern { raw, braces, fg, fg_prefix_len, has_char_wild, .. } => {
          if let Some(fg) = fg
            && (!*has_char_wild || path.is_ascii())
          {
            fast_glob::glob_match(fg, path) || fg_prefix_len.is_some_and(|n| fast_glob::glob_match(&fg[..n], path))
          } else {
            match_glob_fallback(raw, path, *braces)
          }
        }
      }
    }
    fn can_match_under(&self, dir_rel: &str) -> bool {
      match self {
        Self::Never => false,
        Self::Lit(l) => l.len() > dir_rel.len() && l.starts_with(dir_rel) && l.as_bytes()[dir_rel.len()] == b'/',
        Self::Pattern { descent, .. } => descent.can_match_under(dir_rel),
      }
    }
  }

  #[derive(Debug, Clone)]
  pub struct GlobPattern(CompiledGlob);
  impl GlobPattern {
    pub fn try_compile(pat: &str) -> Result<Self, GlobError> {
      let p = pat.trim_end_matches('/');
      Ok(Self(CompiledGlob::compile(p, p, false, &mut 0, MAX_EXPANDED)?))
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
    has_trailing_slash: bool,
    states: usize,
  }
  impl GlobMatcher {
    pub fn try_new<I, S>(raw: I) -> Result<Self, GlobError>
    where
      I: IntoIterator<Item = S>,
      S: AsRef<str>,
    {
      let mut m = Self::default();
      raw.into_iter().try_for_each(|r| m.push_raw(r.as_ref()))?;
      Ok(m)
    }
    pub fn new<I, S>(raw: I) -> Self
    where
      I: IntoIterator<Item = S>,
      S: AsRef<str>,
    {
      let mut m = Self::default();
      raw.into_iter().for_each(|r| _ = m.push_raw(r.as_ref()));
      m
    }
    fn any_in_buckets(&self, first: &str, f: impl Fn(&CompiledGlob) -> bool) -> bool {
      let any = |v: &[usize]| v.iter().any(|&i| f(&self.patterns[i]));
      self.seg_buckets.get(first).is_some_and(|v| any(v)) || any(&self.fallback)
    }
    fn match_buckets(&self, s: &str) -> bool {
      self.any_in_buckets(s.split('/').next().unwrap_or(s), |p| p.matches(s))
    }
    fn match_ext(&self, n: &str) -> bool {
      if self.ext_any.is_empty() && self.ext_root.is_empty() {
        return false;
      }
      file_extension(n).is_some_and(|ext| self.ext_any.contains(ext) || (!n.contains('/') && self.ext_root.contains(ext)))
    }
    fn match_dir_trailing(&self, n: &str) -> bool {
      let first = n.split('/').next().unwrap_or(n);
      if n.len() < 256 {
        let mut buf = [0u8; 256];
        buf[..n.len()].copy_from_slice(n.as_bytes());
        buf[n.len()] = b'/';
        if let Ok(ws) = std::str::from_utf8(&buf[..n.len() + 1]) {
          return self.any_in_buckets(first, |p| p.has_trailing_slash() && p.matches(ws));
        }
      }
      let ws = format!("{n}/");
      self.any_in_buckets(first, |p| p.has_trailing_slash() && p.matches(&ws))
    }
    pub fn is_match(&self, path: &str) -> bool {
      let n = path.trim_start_matches('/');
      !n.is_empty() && (self.literals.contains(n) || self.match_ext(n) || self.match_buckets(n))
    }
    pub(super) fn is_match_dir(&self, path: &str) -> bool {
      let n = path.trim_start_matches('/');
      !n.is_empty() && (self.literals.contains(n) || self.dir_literals.contains(n) || self.match_ext(n) || self.match_buckets(n) || (self.has_trailing_slash && self.match_dir_trailing(n)))
    }
    pub fn static_prefix_dirs(&self) -> Vec<String> {
      if !self.ext_any.is_empty() || !self.ext_root.is_empty() {
        return Vec::new();
      }
      common_prefix(self.literals.iter().map(|l| lit_prefix_dirs(l)).chain(self.patterns.iter().map(|p| match p {
        CompiledGlob::Pattern { raw, .. } => raw_prefix_dirs(raw),
        CompiledGlob::Lit(l) => lit_prefix_dirs(l),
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
      let best = self.literals.iter().map(|l| lit_depth(l)).max().unwrap_or(0).max(usize::from(!self.ext_root.is_empty()));
      self.patterns.iter().try_fold(best, |b, p| match p {
        CompiledGlob::Never => Some(b),
        CompiledGlob::Lit(l) => Some(b.max(lit_depth(l))),
        CompiledGlob::Pattern { raw, .. } => Some(b.max(raw_max_slashes(raw)? + 1)),
      })
    }
    pub fn can_match_under(&self, dir_rel: &str) -> bool {
      let d = dir_rel.trim_matches('/');
      if d.is_empty() {
        return !self.literals.is_empty() || !self.patterns.is_empty() || !self.ext_any.is_empty() || !self.ext_root.is_empty();
      }
      !self.ext_any.is_empty() || self.literal_ancestors.contains(d) || self.any_in_buckets(d.split('/').next().unwrap_or(d), |p| p.can_match_under(d))
    }
    fn push_raw(&mut self, raw: &str) -> Result<(), GlobError> {
      let t = raw.trim_start_matches('/');
      if t.is_empty() {
        return Ok(());
      }
      if let Some(lit) = as_literal(t, true) {
        if let Some(dir_lit) = lit.strip_suffix('/')
          && !dir_lit.is_empty()
        {
          self.dir_literals.insert(dir_lit.to_owned());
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
      if let Some((is_any, exts)) = extract_ext_pattern(t) {
        check_brace_depth(t, raw)?;
        let mut flags = (false, false);
        scan_pat(t, raw, true, 0, &mut self.states, MAX_EXPANDED, &mut flags)?;
        if !flags.1 {
          let target = if is_any { &mut self.ext_any } else { &mut self.ext_root };
          target.extend(exts);
          return Ok(());
        }
      }
      let compiled = CompiledGlob::compile(t, raw, true, &mut self.states, MAX_EXPANDED)?;
      if let CompiledGlob::Pattern { ref raw, trailing_slash, .. } = compiled {
        self.has_trailing_slash |= trailing_slash;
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

  fn file_extension(path: &str) -> Option<&str> {
    path.rsplit('/').next()?.rsplit_once('.').map(|(_, ext)| ext).filter(|e| !e.is_empty())
  }
  fn extract_ext_pattern(t: &str) -> Option<(bool, Vec<String>)> {
    let (is_any, rest) = if let Some(r) = t.strip_prefix("**/*.") { (true, r) } else { (false, t.strip_prefix("*.")?) };
    let valid_ext = |s: &str| as_literal(s, true).filter(|e| !e.is_empty() && !e.contains('/') && !e.contains('.'));
    if let Some(ext) = valid_ext(rest) {
      return Some((is_any, vec![ext]));
    }
    let (alts, len) = rest.starts_with('{').then(|| find_brace(rest)).flatten()?;
    if len != rest.len() || alts.is_empty() {
      return None;
    }
    let exts: Option<Vec<String>> = alts.into_iter().map(valid_ext).collect();
    Some((is_any, exts?))
  }
  fn esc_len(s: &str, i: usize) -> usize {
    1 + s[i + 1..].chars().next().map_or(0, char::len_utf8)
  }
  fn skip_atom(s: &str, i: usize) -> Option<usize> {
    match s.as_bytes()[i] {
      b'\\' => Some((i + esc_len(s, i)).min(s.len())),
      b'[' => Some(i + parse_bracket(&s[i..]).map_or(1, |(_, _, len, _)| len)),
      _ => None,
    }
  }
  fn lit_prefix_dirs(lit: &str) -> Vec<String> {
    split_prefix_dirs(lit.rsplit_once('/').map_or("", |(d, _)| d))
  }
  fn lit_depth(lit: &str) -> usize {
    lit.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1
  }
  fn scan_pat(s: &str, orig: &str, braces: bool, depth: usize, cost: &mut usize, cap: usize, flags: &mut (bool, bool)) -> Result<(), GlobError> {
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
      *cost = cost.saturating_add(1);
      if *cost > cap {
        return Err(GlobError::PatternTooComplex { pattern: orig.into(), max_states: cap });
      }
      match b[i] {
        b'\\' => match s[i + 1..].chars().next() {
          Some(ch) => i += 1 + ch.len_utf8(),
          None => (flags.1, i) = (true, i + 1),
        },
        b'{' if braces => match find_brace(&s[i..]) {
          Some((alts, len)) if depth < MAX_BRACE_DEPTH => {
            for a in alts {
              let mut sub = (false, false);
              scan_pat(a, orig, true, depth + 1, cost, cap, &mut sub)?;
              flags.0 |= sub.0;
            }
            i += len;
          }
          Some(_) => return Err(GlobError::NestedBraceTooDeep { pattern: orig.into(), max_depth: MAX_BRACE_DEPTH }),
          None => i += 1,
        },
        b'[' => match parse_bracket(&s[i..]) {
          Some((_, _, len, _)) => (flags.0, i) = (true, i + len),
          None => i += 1,
        },
        b'?' => (flags.0, i) = (true, i + 1),
        _ => match s[i..].chars().next() {
          Some(c) => i += c.len_utf8(),
          None => break,
        },
      }
    }
    Ok(())
  }
  fn prepare_fast_glob(norm: &str, braces: bool) -> Option<String> {
    fn emit_fg(s: &str, braces: bool, at_seg_start: bool, depth: usize, groups: &mut usize, out: &mut String) -> Option<()> {
      let (b, mut i) = (s.as_bytes(), 0);
      while i < b.len() {
        let cur_seg_start = (i == 0 && at_seg_start) || (i > 0 && b[i - 1] == b'/');
        match b[i] {
          b'!' if out.is_empty() && i == 0 => {
            out.push_str(r"\!");
            i += 1;
          }
          b'\\' => {
            let ch = s[i + 1..].chars().next()?;
            if matches!(ch, '\\' | '*' | '?' | '[' | ']' | '{' | '}' | ',' | '!') {
              out.push('\\');
            }
            out.push(ch);
            i += 1 + ch.len_utf8();
          }
          b'{' => {
            if !braces {
              out.push_str(r"\{");
              i += 1;
            } else if let Some((alts, len)) = find_brace(&s[i..]) {
              *groups += 1;
              if depth >= 10 || *groups > 10 {
                return None;
              }
              out.push('{');
              for (idx, alt) in alts.iter().enumerate() {
                if idx > 0 {
                  out.push(',');
                }
                if (!cur_seg_start && (alt.starts_with("**/") || *alt == "**")) || alt.ends_with("/**") {
                  return None;
                }
                emit_fg(alt, true, cur_seg_start, depth + 1, groups, out)?;
              }
              out.push('}');
              i += len;
            } else {
              out.push_str(r"\{");
              i += 1;
            }
          }
          b'[' => {
            if let Some((rs, neg, len, non_fg)) = parse_bracket(&s[i..]) {
              if non_fg && rs.iter().any(|&(lo, hi)| !lo.is_ascii() || !hi.is_ascii()) {
                return None;
              }
              out.push('[');
              if neg {
                out.push('!');
              }
              for &(lo, hi) in &rs {
                let push_cls_char = |out: &mut String, c: char| {
                  if matches!(c, '\\' | ']' | '-') {
                    out.push('\\');
                  }
                  out.push(c);
                };
                push_cls_char(out, lo);
                if lo != hi {
                  out.push('-');
                  push_cls_char(out, hi);
                }
              }
              out.push(']');
              i += len;
            } else {
              out.push_str(r"\[");
              i += 1;
            }
          }
          _ => {
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
          }
        }
      }
      Some(())
    }
    let mut out = String::with_capacity(norm.len() + 4);
    let mut groups = 0usize;
    emit_fg(norm, braces, true, 0, &mut groups, &mut out)?;
    fast_glob::validate(&out).ok()?;
    Some(out)
  }
  fn check_brace_depth(s: &str, orig: &str) -> Result<(), GlobError> {
    let (b, mut i) = (s.as_bytes(), 0);
    let mut stack: Vec<usize> = Vec::new();
    while i < b.len() {
      if let Some(next) = skip_atom(s, i) {
        i = next;
        continue;
      }
      match b[i] {
        b'{' => {
          stack.push(0);
          i += 1;
        }
        b'}' => {
          if let Some(child_depth) = stack.pop() {
            let depth = child_depth + 1;
            if depth > MAX_BRACE_DEPTH {
              return Err(GlobError::NestedBraceTooDeep { pattern: orig.into(), max_depth: MAX_BRACE_DEPTH });
            }
            if let Some(parent) = stack.last_mut() {
              *parent = (*parent).max(depth);
            }
          }
          i += 1;
        }
        _ => i += 1,
      }
    }
    Ok(())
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
  fn split_prefix_dirs(dir: &str) -> Vec<String> {
    dir.split('/').take_while(|s| !s.is_empty() && *s != "." && *s != "..").map(str::to_owned).collect()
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
  fn raw_prefix_dirs(s: &str) -> Vec<String> {
    if s.starts_with('{')
      && let Some((alts, _)) = find_brace(s)
    {
      return if alts.is_empty() { Vec::new() } else { common_prefix(alts.into_iter().map(raw_prefix_dirs)) };
    }
    let (mut lead, mut i, b) = (String::new(), 0, s.as_bytes());
    while i < b.len() {
      match b[i] {
        b'\\' => match s[i + 1..].chars().next() {
          Some(c) => (lead.push(c), i += 1 + c.len_utf8()).0,
          None => break,
        },
        b'*' | b'?' | b'[' | b'{' => break,
        _ => {
          let Some(c) = s[i..].chars().next() else { break };
          lead.push(c);
          i += c.len_utf8();
        }
      }
    }
    split_prefix_dirs(if &s[i..] == "**" && lead.ends_with('/') { lead.trim_end_matches('/') } else { lead.rsplit_once('/').map_or("", |(d, _)| d) })
  }
  fn star_run(b: &[u8], i: usize, end: usize) -> (usize, bool) {
    let (prev_slash, mut j) = (i == 0 || b[i - 1] == b'/', i);
    while j < end && b[j] == b'*' {
      j += 1;
    }
    (j, j - i == 2 && prev_slash && (j == end || b[j] == b'/'))
  }
  fn raw_max_slashes(s: &str) -> Option<usize> {
    let (b, mut i, mut slashes) = (s.as_bytes(), 0, 0usize);
    while i < b.len() {
      if let Some(next) = skip_atom(s, i) {
        i = next;
        continue;
      }
      match b[i] {
        b'{' => match find_brace(&s[i..]) {
          Some((alts, len)) => (slashes += alts.into_iter().try_fold(0usize, |m, a| Some(m.max(raw_max_slashes(a)?)))?, i += len).0,
          None => i += 1,
        },
        b'*' => match star_run(b, i, b.len()) {
          (_, true) => return None,
          (j, false) => i = j,
        },
        b'/' => (slashes, i) = (slashes + 1, i + 1),
        _ => match s[i..].chars().next() {
          Some(c) => i += c.len_utf8(),
          None => break,
        },
      }
    }
    Some(slashes)
  }
  fn split_top_segments(s: &str, braces: bool) -> Vec<&str> {
    let (b, mut i, mut start, mut out) = (s.as_bytes(), 0, 0, Vec::new());
    while i < b.len() {
      if let Some(next) = skip_atom(s, i) {
        i = next;
        continue;
      }
      match b[i] {
        b'{' if braces => i += find_brace(&s[i..]).map_or(1, |(_, len)| len),
        b'/' => (out.push(&s[start..i]), i += 1, start = i).0,
        _ => i += 1,
      }
    }
    out.push(&s[start..]);
    out
  }
  fn pattern_ends_with_slash(s: &str, braces: bool) -> bool {
    if s.ends_with('/') {
      return true;
    }
    if !braces || !s.ends_with('}') {
      return false;
    }
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
      if let Some(next) = skip_atom(s, i) {
        i = next;
        continue;
      }
      match b[i] {
        b'{' => match find_brace(&s[i..]) {
          Some((alts, len)) if i + len == b.len() => {
            let prev_slash = i > 0 && b[i - 1] == b'/';
            return alts.into_iter().any(|a| (prev_slash && a.is_empty()) || pattern_ends_with_slash(a, true));
          }
          Some((_, len)) => i += len,
          None => i += 1,
        },
        _ => i += 1,
      }
    }
    false
  }
  fn first_segments(raw: &str) -> Option<Vec<String>> {
    let segs = split_top_segments(raw, true);
    let first = (segs.len() >= 2).then_some(segs[0])?;
    if let Some(lit) = as_literal(first, true)
      && !lit.is_empty()
    {
      return Some(vec![lit]);
    }
    let (alts, _) = first.starts_with('{').then(|| find_brace(first)).flatten().filter(|(a, l)| *l == first.len() && !a.is_empty())?;
    alts.into_iter().map(|a| as_literal(a, true).filter(|s| !s.is_empty() && !s.contains('/'))).collect()
  }
  pub(super) fn as_literal(s: &str, braces: bool) -> Option<String> {
    let (mut out, mut cs) = (String::with_capacity(s.len()), s.chars());
    while let Some(c) = cs.next() {
      if c == '\\' {
        out.push(cs.next()?);
      } else if matches!(c, '*' | '?' | '[') || (braces && c == '{') {
        return None;
      } else {
        out.push(c);
      }
    }
    Some(out)
  }
  fn parse_bracket(s: &str) -> Option<Bracket> {
    let mut it = s[1..].char_indices().peekable();
    let neg = it.next_if(|&(_, c)| c == '!' || c == '^').is_some();
    let (mut rs, mut first, mut non_fg) = (Vec::new(), true, false);
    while let Some((idx, c)) = it.next() {
      if c == ']' && !first {
        return Some((rs, neg, 2 + idx, non_fg));
      }
      first = false;
      let a = if c == '\\' { it.next()?.1 } else { c };
      non_fg |= !a.is_ascii();
      let saved = it.clone();
      if it.next_if(|&(_, n)| n == '-').is_some()
        && let Some((_, ec)) = it.next_if(|&(_, n)| n != ']')
      {
        let b = if ec == '\\' { it.next()?.1 } else { ec };
        non_fg |= !b.is_ascii() || a > b;
        rs.push((a.min(b), a.max(b)));
      } else {
        it = saved;
        rs.push((a, a));
      }
    }
    None
  }
  fn find_brace(s: &str) -> Option<(Vec<&str>, usize)> {
    let (b, mut i, mut nest, mut start, mut alts) = (s.as_bytes(), 1, 0usize, 1, Vec::new());
    while i < b.len() {
      if let Some(next) = skip_atom(s, i) {
        i = next;
        continue;
      }
      match b[i] {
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
  fn build_brace_map(pat: &str, braces: bool) -> Vec<usize> {
    if !braces || !pat.contains('{') {
      return Vec::new();
    }
    let (b, mut i, mut close_of, mut stack) = (pat.as_bytes(), 0, vec![0usize; pat.len()], Vec::<(usize, Vec<usize>)>::new());
    while i < b.len() {
      if let Some(next) = skip_atom(pat, i) {
        i = next;
        continue;
      }
      match b[i] {
        b'{' => (stack.push((i, Vec::new())), i += 1).0,
        b',' => {
          if let Some((_, commas)) = stack.last_mut() {
            commas.push(i);
          }
          i += 1;
        }
        b'}' => {
          if let Some((open, commas)) = stack.pop() {
            close_of[open] = i;
            close_of[i] = i;
            for c in commas {
              close_of[c] = i;
            }
          }
          i += 1;
        }
        _ => i += 1,
      }
    }
    close_of
  }
  fn match_glob_fallback(pat: &str, text: &str, braces: bool) -> bool {
    let close_of = build_brace_map(pat, braces);
    let stride = text.len() + 1;
    let total_bits = (pat.len() + 1).saturating_mul(stride).saturating_mul(2);
    let mut visited = vec![0u64; total_bits.div_ceil(64)];
    #[allow(clippy::too_many_arguments)]
    fn go(pat: &str, text: &str, close_of: &[usize], braces: bool, pi: usize, ti: usize, seg_start: bool, visited: &mut [u64]) -> bool {
      let bit = ((pi * (text.len() + 1) + ti) << 1) | usize::from(seg_start);
      let (word, mask) = (bit >> 6, 1u64 << (bit & 63));
      if visited[word] & mask != 0 {
        return false;
      }
      visited[word] |= mask;
      let (pb, tb) = (pat.as_bytes(), text.as_bytes());
      if pi == pb.len() {
        return ti == tb.len();
      }
      let is_branch_end = |idx: usize| idx == pb.len() || (braces && close_of.get(idx).copied().unwrap_or(0) != 0 && matches!(pb[idx], b',' | b'}'));
      match pb[pi] {
        b',' | b'}' if braces && close_of.get(pi).copied().unwrap_or(0) != 0 => go(pat, text, close_of, braces, close_of[pi] + 1, ti, seg_start, visited),
        b'{' if braces && close_of.get(pi).copied().unwrap_or(0) != 0 => {
          let close = close_of[pi];
          let (mut alt_start, mut i) = (pi + 1, pi + 1);
          while i < close {
            if let Some(next) = skip_atom(pat, i) {
              i = next;
              continue;
            }
            if pb[i] == b'{' && close_of[i] != 0 {
              i = close_of[i] + 1;
            } else if pb[i] == b',' {
              if go(pat, text, close_of, braces, alt_start, ti, seg_start, visited) {
                return true;
              }
              i += 1;
              alt_start = i;
            } else {
              i += 1;
            }
          }
          go(pat, text, close_of, braces, alt_start, ti, seg_start, visited)
        }
        b'/' if pi + 3 <= pb.len() && &pb[pi..pi + 3] == b"/**" && is_branch_end(pi + 3) => {
          go(pat, text, close_of, braces, pi + 3, ti, false, visited) || (ti < tb.len() && tb[ti] == b'/' && go(pat, text, close_of, braces, pi + 1, ti + 1, true, visited))
        }
        b'*' => {
          let mut j = pi;
          while j < pb.len() && pb[j] == b'*' {
            j += 1;
          }
          let is_gs = j - pi == 2 && seg_start && (is_branch_end(j) || pb.get(j) == Some(&b'/'));
          if is_gs && pb.get(j) == Some(&b'/') {
            if go(pat, text, close_of, braces, j + 1, ti, true, visited) {
              return true;
            }
            if let Some(rel) = tb[ti..].iter().position(|&c| c == b'/') {
              return go(pat, text, close_of, braces, pi, ti + rel + 1, true, visited);
            }
            false
          } else if is_gs {
            if go(pat, text, close_of, braces, j, ti, false, visited) {
              return true;
            }
            ti < tb.len() && go(pat, text, close_of, braces, pi, ti + text[ti..].chars().next().map_or(1, char::len_utf8), true, visited)
          } else {
            if go(pat, text, close_of, braces, j, ti, false, visited) {
              return true;
            }
            ti < tb.len() && tb[ti] != b'/' && go(pat, text, close_of, braces, pi, ti + text[ti..].chars().next().map_or(1, char::len_utf8), false, visited)
          }
        }
        b'?' => text[ti..].chars().next().is_some_and(|c| c != '/' && go(pat, text, close_of, braces, pi + 1, ti + c.len_utf8(), false, visited)),
        b'[' => match parse_bracket(&pat[pi..]) {
          Some((rs, neg, len, _)) => text[ti..]
            .chars()
            .next()
            .is_some_and(|c| c != '/' && (rs.iter().any(|&(lo, hi)| c >= lo && c <= hi) != neg) && go(pat, text, close_of, braces, pi + len, ti + c.len_utf8(), false, visited)),
          None => ti < tb.len() && tb[ti] == b'[' && go(pat, text, close_of, braces, pi + 1, ti + 1, false, visited),
        },
        b'\\' => pat[pi + 1..].chars().next().is_some_and(|ch| text[ti..].starts_with(ch) && go(pat, text, close_of, braces, pi + 1 + ch.len_utf8(), ti + ch.len_utf8(), ch == '/', visited)),
        _ => pat[pi..].chars().next().is_some_and(|ch| text[ti..].starts_with(ch) && go(pat, text, close_of, braces, pi + ch.len_utf8(), ti + ch.len_utf8(), ch == '/', visited)),
      }
    }
    go(pat, text, &close_of, braces, 0, 0, true, &mut visited)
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
    let mut rules = Vec::with_capacity(entries.len());
    let mut global = Vec::new();
    let mut by_first: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
    let mut max_pos = None;
    for (idx, entry) in entries.iter().enumerate() {
      let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
      let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
      let base: Vec<_> = segs.iter().map_while(|s| as_literal(s, false)).collect();
      if !neg {
        max_pos = Some(idx);
      }
      if let Some(first) = base.first() {
        by_first.entry(first.clone()).or_default().push(idx);
      } else {
        global.push(idx);
      }
      let pat = if base.len() < segs.len() { Some(GlobPattern::try_compile(&segs.join("/")).map_err(|e| FsError::invalid_path(None, e.to_string()))?) } else { None };
      rules.push((neg, base.join("/"), pat));
    }
    Ok(Arc::new(move |path: &str, is_dir: bool| {
      let first = path.split('/').next().unwrap_or("");
      let bucket = (!first.is_empty()).then(|| by_first.get(first).map(Vec::as_slice)).flatten().unwrap_or(&[]);
      let find_best = |idxs: &[usize]| {
        idxs.iter().rev().copied().find(|&i| {
          let (_, ref base, ref pat) = rules[i];
          path_prefix_match(base, path) && pat.as_ref().is_none_or(|g| matches_upward(g, path, base.len()))
        })
      };
      let best = find_best(&global).max(find_best(bucket));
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
      let has_pos = |idxs: &[usize]| {
        idxs.iter().rev().copied().take_while(|&i| i >= min_idx).any(|i| {
          let (neg, ref base, _) = rules[i];
          !neg && (path_prefix_match(base, path) || path_prefix_match(path, base))
        })
      };
      has_pos(&global) || has_pos(bucket)
    }))
  }
}

struct StreamSlot {
  stream: Option<ByteStream>,
  polled: bool,
}
struct ReclaimableStream(Arc<Mutex<StreamSlot>>);
impl Stream for ReclaimableStream {
  type Item = FsResult<Vec<u8>>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let mut guard = lock(&self.0);
    guard.polled = true;
    match guard.stream.as_mut() {
      Some(s) => {
        let res = s.as_mut().poll_next(cx);
        if matches!(res, Poll::Ready(None)) {
          guard.stream = None;
        }
        res
      }
      None => Poll::Ready(None),
    }
  }
}
enum WriteBody {
  Bytes(Vec<u8>),
  Stream(Arc<Mutex<StreamSlot>>),
}
impl WriteBody {
  fn into_stream(self) -> ByteStream {
    match self {
      Self::Bytes(b) => bytes_stream(b),
      Self::Stream(slot) => Box::pin(ReclaimableStream(slot)),
    }
  }
  fn take(&self) -> ByteStream {
    match self {
      Self::Bytes(b) => bytes_stream(b.clone()),
      Self::Stream(slot) => Box::pin(ReclaimableStream(Arc::clone(slot))),
    }
  }
  fn can_retry(&self) -> bool {
    match self {
      Self::Bytes(_) => true,
      Self::Stream(slot) => !lock(slot).polled,
    }
  }
}
fn op_ctx(root: Option<PathBuf>) -> OpContext {
  root.map_or_else(OpContext::unconfined, OpContext::confined)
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
struct MountTable {
  catch_all: Option<Mount>,
  schemes: HashMap<String, Mount>,
  prefixes: HashMap<String, BTreeMap<String, Mount>>,
}
impl MountTable {
  fn insert(&mut self, m: Mount) -> Result<(), String> {
    let p = m.prefix.as_str();
    if p.is_empty() {
      if let Some(e) = self.catch_all.as_ref().or_else(|| self.schemes.values().next()).map(|m| m.prefix.clone()).or_else(|| self.prefixes.values().find_map(|map| map.keys().next().cloned())) {
        return Err(e);
      }
      self.catch_all = Some(m);
      return Ok(());
    }
    if let Some(existing) = &self.catch_all {
      return Err(existing.prefix.clone());
    }
    if let Some(sc) = p.strip_suffix(':') {
      if let Some(e) = self.schemes.get(sc).map(|m| &m.prefix).or_else(|| self.prefixes.get(sc).and_then(|map| map.keys().next())) {
        return Err(e.clone());
      }
      self.schemes.insert(sc.to_owned(), m);
      return Ok(());
    }
    let sc = p.split_once(':').map_or("", |(s, _)| s);
    if let Some(e) = self.schemes.get(sc) {
      return Err(e.prefix.clone());
    }
    let map = self.prefixes.entry(sc.to_owned()).or_default();
    if let Some((k, _)) = map
      .range::<str, _>((Bound::Unbounded, Bound::Included(p)))
      .next_back()
      .filter(|(k, _)| p.starts_with(k.as_str()))
      .or_else(|| map.range::<str, _>((Bound::Included(p), Bound::Unbounded)).next().filter(|(k, _)| k.starts_with(p)))
    {
      return Err(k.clone());
    }
    map.insert(m.prefix.clone(), m);
    Ok(())
  }
  fn remove(&mut self, prefix: &str) {
    if prefix.is_empty() {
      self.catch_all = None;
    } else if let Some(sc) = prefix.strip_suffix(':') {
      self.schemes.remove(sc);
    } else {
      let sc = prefix.split_once(':').map_or("", |(s, _)| s);
      if self.prefixes.get_mut(sc).is_some_and(|m| {
        m.remove(prefix);
        m.is_empty()
      }) {
        self.prefixes.remove(sc);
      }
    }
  }
  fn match_url_ref(&self, url: &Url) -> Option<&Mount> {
    let sc = url.scheme();
    if let Some(m) = self.catch_all.as_ref().or_else(|| self.schemes.get(sc)) {
      return Some(m);
    }
    let (map, s) = (self.prefixes.get(sc)?, url.as_str());
    map.range::<str, _>((Bound::Unbounded, Bound::Included(s))).next_back().filter(|(k, _)| s.starts_with(k.as_str())).map(|(_, m)| m).or_else(|| map.get(&format!("{s}/")))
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
  ensure(is_hierarchical(&url), || fserr(FsErrorCode::InvalidPath, &url, format!("invalid base URL {url}")))?;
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
fn conf_root(policy: Option<&FsPolicy>, url: &Url, report_url: &Url, req: FsPermissionSet, op: &str) -> FsResult<Option<PathBuf>> {
  let Some(pol) = policy else {
    return Ok(None);
  };
  let deny = || denied(report_url, format!("policy denied {op}() for {report_url}"));
  ensure(pol.permits(url, req), deny)?;
  #[cfg(not(target_arch = "wasm32"))]
  if pol.requires_local_confinement(url, req) {
    return Ok(Some(pol.confinement_root(url, req).and_then(|u| u.to_file_path().ok()).ok_or_else(deny)?));
  }
  Ok(None)
}
async fn canonicalize_for_policy(p: &dyn FsProvider, url: &Url, pol: &FsPolicy, req: FsPermissionSet, ctx: &OpContext) -> FsResult<Url> {
  if !p.supported_ops().realpath {
    return Ok(url.clone());
  }
  if let Some(res) = p.resolve_policy_url(url.clone(), ctx).await {
    return res;
  }
  let (tr, mut cur, mut suf) = (is_trailing_dir(url), url.clone(), Vec::new());
  let finish = |mut base: Url, mut suf: Vec<String>| {
    if suf.is_empty() {
      if tr && is_hierarchical(&base) {
        ensure_trailing_slash(&mut base);
      }
      base
    } else {
      suf.reverse();
      append_encoded_segments(&base, &suf, tr)
    }
  };
  loop {
    match p.realpath(cur.clone(), ctx).await {
      Ok(r) => return Ok(finish(r.url, suf)),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) && e.url.as_deref().is_none_or(|eu| pol.permits(eu, req)) => {
        let Some((par, leaf, _)) = split_parent_leaf(&cur) else {
          return Ok(finish(cur, suf));
        };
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
    let fallback = err.url.as_deref().and_then(|eu| allowed.iter().find(|&&(u, _)| u == eu).map(|&(u, _)| u)).unwrap_or(primary);
    err.url = Some(Box::new(fallback.clone()));
  }
  err
}
fn redact_err(policy: Option<&FsPolicy>, err: FsError, requested: &Url, req: FsPermissionSet, op: &str) -> FsError {
  redact_err_any(policy, err, &[(requested, req)], op)
}
fn redact_pair_err(policy: Option<&FsPolicy>, err: FsError, src: (&Url, FsPermissionSet), dst: (&Url, FsPermissionSet), op: &str) -> FsError {
  redact_err_any(policy, err, &[src, dst], op)
}
async fn resolve_policy_url_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
  let Some(pol) = policy.filter(|_| m.provider.supported_ops().realpath) else {
    return Ok(url.clone());
  };
  let (p, map_err) = (m.provider.as_ref(), |e: FsError| redact_err(Some(pol), e, url, req, op));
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
    return Ok((url.clone(), OpContext::confined(root)));
  }
  let c = resolve_policy_url_with(policy, m, url, req, op, fl).await?;
  let root = conf_root(policy, &c, url, req, op)?;
  Ok((c, op_ctx(root)))
}
async fn check_ver(prov: &dyn FsProvider, pref: &str, dest: &Url, exp: Option<&str>, follow: bool, ctx: &OpContext) -> FsResult<()> {
  let Some(exp) = exp else {
    return Ok(());
  };
  match_version(dest, stat_opt(dest, prov, follow, ctx).await?.as_ref(), exp, pref)
}
struct WalkDirFrame {
  url: Arc<Url>,
  canon_url: Option<Arc<Url>>,
  rel_prefix: String,
  depth: usize,
  ignore_missing: bool,
}
struct WalkState {
  fs: Fs,
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  static_prefix: Vec<String>,
  stack: Vec<WalkDirFrame>,
  frame_dirs: Vec<WalkDirFrame>,
  cur_frame: Option<WalkDirFrame>,
  pending: VecDeque<(String, EntryType)>,
  prefix_pending: VecDeque<WalkEntry>,
  rel_buf: String,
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
  fn push_dir(&mut self, mut url: Url, canon_url: Option<Url>, rel: String, depth: usize) {
    ensure_trailing_slash(&mut url);
    self.frame_dirs.push(WalkDirFrame { url: Arc::new(url), canon_url: canon_url.map(Arc::new), rel_prefix: rel, depth: depth + 1, ignore_missing: false });
  }
  fn finish_dir_entry(&mut self, url: Url, canon_url: Option<Url>, rel: String, depth: usize, descend: bool, yield_dir: bool) -> Option<WalkEntry> {
    if !yield_dir {
      if descend {
        self.push_dir(url, canon_url, rel, depth);
      }
      return None;
    }
    if descend {
      self.push_dir(url.clone(), canon_url, rel.clone(), depth);
    }
    Some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth })
  }
  fn matches_entry(&self, rel: &str, depth: usize, is_dir: bool) -> bool {
    depth >= self.opts.min_depth && (!is_dir || self.opts.include_dirs) && self.matcher.as_ref().is_none_or(|m| m.is_match(rel))
  }
  fn visit_canon(&mut self, mut canon: Url) -> Option<Url> {
    ensure_trailing_slash(&mut canon);
    (self.permits_read(&canon) && self.visited.insert(canon.clone())).then_some(canon)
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
      let canon_url = if self.opts.follow_symlinks { self.visit_canon(self.fs.realpath(&root_url).await?).map(Arc::new) } else { None };
      self.stack.push(WalkDirFrame { url: Arc::new(root_url), canon_url, rel_prefix: String::new(), depth: 1, ignore_missing: false });
      return Ok(true);
    }
    let (mut cur_dir_url, mut cur_rel, mut pending_matches, mut verified_dir) = (root_url, String::new(), Vec::new(), false);
    for (idx, seg) in prefix.iter().enumerate() {
      let depth = idx + 1;
      cur_rel.extend([if cur_rel.is_empty() { "" } else { "/" }, seg.as_str()]);
      if self.opts.max_depth.is_some_and(|m| depth > m) || self.is_excluded(&cur_rel, true) {
        return Ok(false);
      }
      let entry_url = resolve_path([seg.as_str()], Some(&cur_dir_url))?;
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
        pending_matches.push(WalkEntry { url: entry_url, relative_path: cur_rel.clone(), entry_type: EntryType::Directory, depth });
      }
      cur_dir_url = dir_url;
    }
    let canon_url = if self.opts.follow_symlinks {
      match self.fs.realpath(&cur_dir_url).await {
        Ok(canon) => match self.visit_canon(canon) {
          Some(c) => Some(c),
          None => return Ok(false),
        },
        Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory | FsErrorCode::InterceptDenied) => return Ok(false),
        Err(e) => return Err(e),
      }
    } else {
      None
    };
    if !pending_matches.is_empty() && !verified_dir && self.stat_is_dir(&cur_dir_url, self.opts.follow_symlinks).await? == Some(false) {
      return Ok(false);
    }
    self.prefix_pending.extend(pending_matches);
    if self.can_descend(&cur_rel, prefix.len()) {
      self.stack.push(WalkDirFrame { url: Arc::new(cur_dir_url), canon_url: canon_url.map(Arc::new), rel_prefix: cur_rel, depth: 1 + prefix.len(), ignore_missing: true });
    }
    Ok(true)
  }
  #[allow(clippy::too_many_arguments)]
  async fn eval_entry(
    &mut self, frame_url: &Url, frame_canon: Option<&Url>, name: String, raw_type: EntryType, rel: String, depth: usize, descend: bool, can_yield: bool,
  ) -> FsResult<Option<WalkEntry>> {
    let is_dir = raw_type == EntryType::Directory;
    let is_sym = raw_type == EntryType::Symlink && self.opts.follow_symlinks;
    let url = resolve_path([name.as_str()], Some(frame_url))?;
    if !self.permits_read(&url) {
      return Ok(None);
    }
    if is_dir {
      let canon_child = match frame_canon.filter(|_| self.opts.follow_symlinks) {
        Some(base_canon) => Some(match self.visit_canon(resolve_path([name.as_str()], Some(base_canon))?) {
          Some(c) => c,
          None => return Ok(None),
        }),
        None => None,
      };
      return Ok(self.finish_dir_entry(url, canon_child, rel, depth, descend, can_yield));
    }
    let entry_type = if is_sym {
      let canon = match self.fs.realpath(&url).await {
        Ok(c) if self.permits_read(&c) => c,
        Ok(_) => return Ok(None),
        Err(e) if e.code == FsErrorCode::InterceptDenied => return Ok(None),
        Err(e) if e.code == FsErrorCode::NotFound => return Ok(can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Symlink, depth })),
        Err(e) => return Err(e),
      };
      let et = match self.fs.stat(&canon).await {
        Ok(st) => st.entry_type,
        Err(e) if e.code == FsErrorCode::InterceptDenied => return Ok(None),
        Err(e) if e.code == FsErrorCode::NotFound => EntryType::Symlink,
        Err(e) => return Err(e),
      };
      if et == EntryType::Directory {
        let Some(c) = (!self.is_excluded(&rel, true)).then(|| self.visit_canon(canon)).flatten() else {
          return Ok(None);
        };
        return Ok(self.finish_dir_entry(url, Some(c), rel, depth, descend, can_yield && self.opts.include_dirs));
      }
      et
    } else {
      raw_type
    };
    Ok((can_yield && (entry_type != EntryType::Directory || self.opts.include_dirs)).then_some(WalkEntry { url, relative_path: rel, entry_type, depth }))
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
        && let Some(f) = self.cur_frame.as_ref()
      {
        self.rel_buf.clear();
        if !f.rel_prefix.is_empty() {
          self.rel_buf.push_str(&f.rel_prefix);
          self.rel_buf.push('/');
        }
        self.rel_buf.push_str(&name);
        let is_dir = raw_type == EntryType::Directory;
        if self.is_excluded(&self.rel_buf, is_dir) {
          continue;
        }
        let depth = f.depth;
        let is_sym = raw_type == EntryType::Symlink && self.opts.follow_symlinks;
        let descend = (is_dir || is_sym) && self.can_descend(&self.rel_buf, depth);
        let can_yield = self.matches_entry(&self.rel_buf, depth, is_dir);
        if !descend && !can_yield && !(is_dir && self.opts.follow_symlinks) {
          continue;
        }
        let (frame_url, frame_canon, rel) = (Arc::clone(&f.url), f.canon_url.as_ref().map(Arc::clone), self.rel_buf.clone());
        match self.eval_entry(&frame_url, frame_canon.as_deref(), name, raw_type, rel, depth, descend, can_yield).await {
          Ok(Some(entry)) => {
            self.yielded += 1;
            return Some(Ok(entry));
          }
          Ok(None) => continue,
          Err(e) => return Some(Err(e)),
        }
      }
      self.cur_frame = None;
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
      (self.pending, self.cur_frame) = (VecDeque::from(entries), Some(frame));
    }
  }
}
fn err_stream(err: FsError) -> BoxStream<'static, FsResult<WalkEntry>> {
  Box::pin(stream::once(async move { Err(err) }))
}
fn compile_glob<I, S>(patterns: I) -> FsResult<GlobMatcher>
where
  I: IntoIterator<Item = S>,
  S: AsRef<str>,
{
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
    if self.policy.as_ref().is_none_or(|p| p.permits(url, req)) { Ok(()) } else { Err(denied(url, format!("policy denied {op}() for {url}"))) }
  }
  fn redact_policy_err(&self, err: FsError, requested: &Url, req: FsPermissionSet, op: &str) -> FsError {
    redact_err(self.policy.as_deref(), err, requested, req, op)
  }
  fn redact_policy_pair_err(&self, err: FsError, src: (&Url, FsPermissionSet), dst: (&Url, FsPermissionSet), op: &str) -> FsError {
    redact_pair_err(self.policy.as_deref(), err, src, dst, op)
  }
  pub fn resolve(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    self.resolve_from(p, self.base_url())
  }
  pub fn resolve_from(&self, p: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
    let u = resolve_path(p, base)?;
    assert_location(&u).map(|()| u)
  }
  pub fn file(&self, p: impl Into<PathInput>) -> FsResult<FileRef> {
    Ok(FileRef::new(self.clone(), self.resolve(p)?))
  }
  pub async fn scope<F: FnOnce(Fs) -> Fut, Fut: Future<Output = T>, T>(&self, f: F) -> T {
    f(self.clone()).await
  }
  #[inline]
  pub async fn read_bytes(&self, p: impl Into<PathInput>) -> FsResult<Vec<u8>> {
    self.read_bytes_with(p, None).await
  }
  pub async fn read_bytes_with(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<Vec<u8>> {
    collect_stream(self.read_stream(&self.resolve(p)?, None, im)?).await
  }
  #[inline]
  pub async fn read_text(&self, p: impl Into<PathInput>) -> FsResult<String> {
    self.read_text_with(p, None).await
  }
  pub async fn read_text_with(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<String> {
    Ok(decode_utf8_strip_bom(self.read_bytes_with(p, im).await?))
  }
  #[inline]
  pub async fn write_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.write_file_with(p, d, WriteOptions::default()).await
  }
  pub async fn write_file_with(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> {
    self.write_source(&self.resolve(p)?, d.into(), o).await
  }
  #[inline]
  pub async fn append_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.append_file_with(p, d, WriteOptions::default()).await
  }
  pub async fn append_file_with(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, mut o: WriteOptions) -> FsResult<WriteResult> {
    o.append = true;
    self.write_source(&self.resolve(p)?, d.into(), o).await
  }
  fn read_stream(&self, u: &Url, range: Option<(Option<i64>, Option<i64>)>, im: Option<String>) -> FsResult<ByteStream> {
    let open = self.open_read(u, range, im)?;
    Ok(Box::pin(stream::once(open).flat_map(|r| match r {
      Ok(rd) => rd.stream,
      Err(e) => Box::pin(stream::once(async move { Err(e) })),
    })))
  }
  async fn run_op<T>(
    &self, p: impl Into<PathInput>, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, op: &str, fl: bool,
    f: impl for<'a> FnOnce(&'a dyn FsProvider, Url, &'a OpContext) -> BoxFuture<'a, FsResult<T>>,
  ) -> FsResult<T> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, req, chk, op, fl).await?;
    f(m.provider.as_ref(), c, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, req, op))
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
  #[inline]
  pub async fn mkdir(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.mkdir_with(p, MkdirOptions::default()).await
  }
  #[inline]
  pub async fn mkdir_all(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.mkdir_with(p, MkdirOptions { recursive: true }).await
  }
  pub async fn mkdir_with(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true, |p, c, ctx| p.mkdir(c, opts.recursive, ctx)).await
  }
  pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
    let prefix_url = self.resolve(prefix)?;
    ensure(is_hierarchical(&prefix_url), || inv_path(&prefix_url, format!("non-hierarchical {prefix_url}")))?;
    let (parent, leaf) = if prefix_url.path().ends_with('/') {
      (prefix_url, String::new())
    } else {
      let (par, leaf, _) = split_parent_leaf(&prefix_url).ok_or_else(|| inv_path(&prefix_url, format!("missing parent directory for {prefix_url}")))?;
      (par, leaf)
    };
    self.check_policy(&parent, FsPermissionSet::WRITE, "mkdtemp")?;
    let m = self.route(&parent)?;
    m.require_op(|o| o.mkdir, "mkdtemp", &parent)?;
    let (mut resolved_parent, _) = resolve_target_with(self.policy.as_deref(), &m, &parent, FsPermissionSet::WRITE, "mkdtemp", true).await?;
    ensure_trailing_slash(&mut resolved_parent);
    for attempt in 0..ATOMIC_TEMP_ATTEMPTS {
      let seg = format!("{leaf}{:012x}", next_temp_id());
      let cand_req = append_encoded_segments(&parent, std::slice::from_ref(&seg), true);
      self.check_policy(&cand_req, FsPermissionSet::WRITE, "mkdtemp")?;
      let cand = append_encoded_segments(&resolved_parent, std::slice::from_ref(&seg), true);
      let ctx = op_ctx(conf_root(self.policy.as_deref(), &cand, &cand_req, FsPermissionSet::WRITE, "mkdtemp")?);
      match m.provider.mkdir(cand.clone(), false, &ctx).await {
        Ok(()) => return Ok(cand),
        Err(e) if e.code == FsErrorCode::AlreadyExists && attempt + 1 < ATOMIC_TEMP_ATTEMPTS => {}
        Err(e) => return Err(self.redact_policy_err(e, &cand_req, FsPermissionSet::WRITE, "mkdtemp")),
      }
    }
    unreachable!()
  }
  #[inline]
  pub async fn remove(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.remove_with(p, RemoveOptions::default()).await
  }
  #[inline]
  pub async fn remove_all(&self, p: impl Into<PathInput>) -> FsResult<()> {
    self.remove_with(p, RemoveOptions { recursive: true, ..Default::default() }).await
  }
  pub async fn remove_with(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
    match self.run_op(p, FsPermissionSet::WRITE, |o| o.remove, "remove", false, |p, c, ctx| p.remove(c, opts.recursive, ctx)).await {
      Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
      other => other,
    }
  }
  async fn target_is_absent(&self, m: &Mount, url: &Url, op: &str) -> bool {
    let (Ok(canon), true) = (self.resolve_policy_url(m, url, FsPermissionSet::WRITE, op, false).await, m.provider.supported_ops().stat) else {
      return false;
    };
    let Ok(root) = conf_root(self.policy.as_deref(), &canon, url, FsPermissionSet::WRITE, op) else {
      return false;
    };
    matches!(m.provider.stat(canon, false, &op_ctx(root)).await, Err(e) if e.code == FsErrorCode::NotFound)
  }
  async fn copy_stream(&self, from: &Url, to: &Url, sm: &Mount, dm: &Mount) -> FsResult<u64> {
    let (sops, dops) = (sm.provider.supported_ops(), dm.provider.supported_ops());
    if sops.read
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
    let cleanup_target = self.target_is_absent(dm, to, "copy").await;
    let total = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&total);
    let counted: ByteStream = Box::pin(rd.stream.map(move |item| {
      if let Ok(ref chunk) = item {
        counter.fetch_add(chunk.len() as u64, Ordering::Relaxed);
      }
      item
    }));
    if let Err(err) = self.write_source(to, WriteSource::Stream(counted), WriteOptions::default()).await {
      if cleanup_target && !matches!(err.code, FsErrorCode::AlreadyExists | FsErrorCode::IsADirectory | FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied) {
        let _ = self.remove_with(to, RemoveOptions { recursive: false, force: true }).await;
      }
      return Err(err);
    }
    Ok(total.load(Ordering::Relaxed))
  }
  async fn prep_pair(&self, src: (&Mount, &Url, FsPermissionSet), dst: (&Mount, &Url, FsPermissionSet), op: &str, fl: bool) -> FsResult<(Url, Url, OpContext)> {
    let cf = self.resolve_policy_url(src.0, src.1, src.2, op, fl).await?;
    let ct = self.resolve_policy_url(dst.0, dst.1, dst.2, op, fl).await?;
    let ctx = OpContext::confined_pair(conf_root(self.policy.as_deref(), &cf, src.1, src.2, op)?, conf_root(self.policy.as_deref(), &ct, dst.1, dst.2, op)?);
    Ok((cf, ct, ctx))
  }
  async fn copy_single(&self, from: &Url, to: &Url, sm: &Mount, dm: &Mount) -> FsResult<u64> {
    if sm.id == dm.id && sm.provider.supported_ops().copy {
      let (cf, ct, ctx) = self.prep_pair((sm, from, FsPermissionSet::READ), (dm, to, FsPermissionSet::WRITE), "copy", true).await?;
      return sm.provider.copy(cf, ct, &ctx).await.map_err(|e| self.redact_policy_pair_err(e, (from, FsPermissionSet::READ), (to, FsPermissionSet::WRITE), "copy"));
    }
    self.copy_stream(from, to, sm, dm).await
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
        Ok(mut base) => {
          if suf.is_empty() {
            if tr && is_hierarchical(&base) {
              ensure_trailing_slash(&mut base);
            }
            return base;
          }
          suf.reverse();
          return append_encoded_segments(&base, &suf, tr);
        }
        Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
          let Some((par, leaf, _)) = split_parent_leaf(&cur) else {
            return url.clone();
          };
          suf.push(leaf);
          cur = par;
        }
        Err(_) => return url.clone(),
      }
    }
  }
  #[inline]
  pub async fn copy(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<u64> {
    self.copy_with(src, dest, CopyOptions::default()).await
  }
  pub async fn copy_with(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>, opts: CopyOptions) -> FsResult<u64> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    self.check_policy(&from, FsPermissionSet::READ, "copy")?;
    self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
    let (sm, dm) = (self.route(&from)?, self.route(&to)?);
    if opts.recursive {
      let is_dir = sm.provider.supported_ops().stat && self.lstat(&from).await?.entry_type == EntryType::Directory;
      if is_dir {
        ensure(!Self::is_same_or_descendant(&from, &to), || inv_path(&to, format!("cannot copy directory {from} into itself or descendant {to}")))?;
        if sm.id == dm.id && sm.provider.supported_ops().realpath {
          let (sc, dc) = (self.resolve_for_containment(&from).await, self.resolve_for_containment(&to).await);
          ensure(!Self::is_same_or_descendant(&sc, &dc), || inv_path(&to, format!("cannot copy directory {from} into itself or descendant {to}")))?;
        }
      }
      return self.copy_tree(from, to, sm, dm).await;
    }
    self.copy_single(&from, &to, &sm, &dm).await
  }
  pub async fn symlink(&self, target: impl Into<String>, link: impl Into<PathInput>) -> FsResult<()> {
    let (target, u) = (target.into(), self.resolve(link)?);
    ensure(!target.is_empty(), || inv_path(&u, "empty symlink target"))?;
    self.check_policy(&u, FsPermissionSet::WRITE, "symlink")?;
    let m = self.route(&u)?;
    m.require_op(|o| o.symlink, "symlink", &u)?;
    let c = self.resolve_policy_url(&m, &u, FsPermissionSet::WRITE, "symlink", false).await?;
    let ctx = op_ctx(conf_root(self.policy.as_deref(), &c, &u, FsPermissionSet::WRITE, "symlink")?);
    if self.policy.is_some() {
      let parent = split_parent_leaf(&c).map_or_else(|| c.clone(), |(p, _, _)| p);
      self.check_policy(&resolve_path(target.as_str(), Some(&parent))?, FsPermissionSet::READ, "symlink")?;
    }
    m.provider.symlink(target, c, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "symlink"))
  }
  pub async fn read_link(&self, p: impl Into<PathInput>) -> FsResult<String> {
    self.run_op(p, FsPermissionSet::READ, |o| o.read_link, "read_link", false, |p, c, ctx| p.read_link(c, ctx)).await
  }
  fn copy_tree<'a>(&'a self, from: Url, to: Url, sm: Mount, dm: Mount) -> BoxFuture<'a, FsResult<u64>> {
    Box::pin(async move {
      let entry_type = if sm.provider.supported_ops().stat { self.lstat(&from).await?.entry_type } else { EntryType::File };
      match entry_type {
        EntryType::Directory => {
          self.mkdir(&to).await?;
          let (mut src_dir, mut dst_dir, mut total) = (from, to, 0u64);
          ensure_trailing_slash(&mut src_dir);
          ensure_trailing_slash(&mut dst_dir);
          let mut entries = self.readdir_stream(&src_dir).await?;
          while let Some(ent) = entries.next().await.transpose()? {
            total += self.copy_tree(resolve_path([ent.name.as_str()], Some(&src_dir))?, resolve_path([ent.name.as_str()], Some(&dst_dir))?, sm.clone(), dm.clone()).await?;
          }
          Ok(total)
        }
        EntryType::Symlink if sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink => self.symlink(self.read_link(&from).await?, &to).await.map(|()| 0),
        _ => self.copy_single(&from, &to, &sm, &dm).await,
      }
    })
  }
  pub async fn rename(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    self.check_policy(&from, FsPermissionSet::WRITE, "rename")?;
    self.check_policy(&to, FsPermissionSet::WRITE, "rename")?;
    let (sm, dm) = (self.route(&from)?, self.route(&to)?);
    if sm.id != dm.id {
      self.check_policy(&from, FsPermissionSet::READ, "rename")?;
      let is_dir = sm.provider.supported_ops().stat && self.lstat(&from).await?.entry_type == EntryType::Directory;
      let cleanup_target = self.target_is_absent(&dm, &to, "rename").await;
      let res = async {
        self.copy_tree(from.clone(), to.clone(), sm, dm).await?;
        self.remove_with(&from, RemoveOptions { recursive: is_dir, force: false }).await
      }
      .await;
      if res.is_err() && cleanup_target {
        let _ = self.remove_with(&to, RemoveOptions { recursive: is_dir, force: true }).await;
      }
      return res;
    }
    sm.require_op(|o| o.rename, "rename", &from)?;
    let (cf, ct, ctx) = self.prep_pair((&sm, &from, FsPermissionSet::WRITE), (&sm, &to, FsPermissionSet::WRITE), "rename", false).await?;
    sm.provider.rename(cf, ct, &ctx).await.map_err(|e| self.redact_policy_pair_err(e, (&from, FsPermissionSet::WRITE), (&to, FsPermissionSet::WRITE), "rename"))
  }
  #[inline]
  pub async fn stat(&self, p: impl Into<PathInput>) -> FsResult<Stats> {
    self.stat_with(p, StatOptions::default()).await
  }
  #[inline]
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
    ensure(is_hierarchical(&dir_url), || fserr(FsErrorCode::InvalidPath, &dir_url, format!("non-hierarchical {dir_url}")))?;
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
      ensure(is_hierarchical(&root_url), || fserr(FsErrorCode::InvalidPath, &root_url, format!("non-hierarchical {root_url}")))?;
      ensure_trailing_slash(&mut root_url);
      let exclude = (!opts.exclude.is_empty()).then(|| compile_glob(&opts.exclude)).transpose()?;
      if empty_glob {
        self.check_policy(&root_url, FsPermissionSet::READ, "glob")?;
        return Ok(None);
      }
      if let Some(m_depth) = matcher.as_ref().and_then(GlobMatcher::max_depth) {
        opts.max_depth = Some(opts.max_depth.map_or(m_depth, |o| o.min(m_depth)));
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
        cur_frame: None,
        pending: VecDeque::new(),
        prefix_pending: VecDeque::new(),
        rel_buf: String::new(),
        visited: HashSet::new(),
        yielded: 0,
        init_root: Some(root_url),
        done: false,
      }))
    };
    match build() {
      Ok(Some(state)) => Box::pin(stream::unfold(state, |mut st| async move { st.next_item().await.map(|item| (item, st)) })),
      Ok(None) => Box::pin(stream::empty()),
      Err(e) => err_stream(e),
    }
  }
  #[inline]
  pub fn walk(&self, root: impl Into<PathInput>) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_with(root, WalkOptions::default())
  }
  pub fn walk_with(&self, root: impl Into<PathInput>, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_stream(root.into(), None, false, opts)
  }
  #[inline]
  pub fn glob<I, S>(&self, root: impl Into<PathInput>, patterns: I) -> BoxStream<'static, FsResult<WalkEntry>>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
  {
    self.glob_with(root, patterns, WalkOptions::default())
  }
  pub fn glob_with<I, S>(&self, root: impl Into<PathInput>, patterns: I, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>>
  where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
  {
    let mut it = patterns.into_iter().peekable();
    if it.peek().is_none() {
      self.walk_stream(root.into(), None, true, opts)
    } else {
      match compile_glob(it) {
        Ok(m) => self.walk_stream(root.into(), Some(m), false, opts),
        Err(e) => err_stream(e),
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
    let r = m.provider.realpath(c, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::READ, "realpath"))?.url;
    self.check_policy(&r, FsPermissionSet::READ, "realpath").map(|()| r)
  }
  pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
    let base_url = intercept.base_url().map(|u| norm_base(u.clone())).transpose()?.or_else(|| self.base_url.clone());
    let merged = match self.policy.as_ref() {
      Some(e) => e.intercept().intersect(&intercept),
      None => intercept,
    };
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
  async fn resolve_policy_url(&self, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
    resolve_policy_url_with(self.policy.as_deref(), m, url, req, op, follow_leaf).await
  }
  async fn prep_confined(&self, url: &Url, req: FsPermissionSet, chk: fn(SupportedOps) -> bool, name: &str, fl: bool) -> FsResult<(Mount, Url, OpContext)> {
    self.check_policy(url, req, name)?;
    let m = self.route(url)?;
    m.require_op(chk, name, url)?;
    let (c, ctx) = resolve_target_with(self.policy.as_deref(), &m, url, req, name, fl).await?;
    Ok((m, c, ctx))
  }
  #[inline]
  pub async fn resolve_and_stat(&self, p: impl Into<PathInput>) -> FsResult<ResolveAndStatResult> {
    self.resolve_and_stat_with(p, StatOptions::default()).await
  }
  pub async fn resolve_and_stat_with(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.stat, "resolve_and_stat", fl).await?;
    let res = m.provider.resolve_and_stat(c, fl, &ctx).await.map_err(|err| self.redact_policy_err(err, &u, FsPermissionSet::READ, "resolve_and_stat"))?;
    self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat").map(|()| res)
  }
  pub async fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions) -> FsResult<Vec<FsResult<ResolveAndStatResult>>> {
    if urls.is_empty() {
      return Ok(Vec::new());
    }
    let mut runs: Vec<(Mount, Option<PathBuf>, usize, usize)> = Vec::new();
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
    let check_item = |item: Option<FsResult<ResolveAndStatResult>>, u: &Url| match item {
      Some(Ok(r)) => self.check_policy(&r.url, FsPermissionSet::READ, "resolve_and_stat_batch").map(|()| r),
      Some(Err(err)) => Err(self.redact_policy_err(err, u, FsPermissionSet::READ, "resolve_and_stat_batch")),
      None => Err(fserr(FsErrorCode::Unknown, u, "provider returned short batch")),
    };
    let mut out = Vec::with_capacity(urls.len());
    for (m, root, start, end) in runs {
      let slice = &urls[start..end];
      if self.policy.is_some() && m.provider.supported_ops().realpath && root.is_none() {
        let (mut pre, mut dispatch) = (Vec::with_capacity(slice.len()), Vec::with_capacity(slice.len()));
        for u in slice {
          pre.push(self.resolve_policy_url(&m, u, FsPermissionSet::READ, "resolve_and_stat_batch", opts.follow || is_trailing_dir(u)).await.map(|c| dispatch.push(c)));
        }
        let mut batch = if dispatch.is_empty() { Vec::new() } else { m.provider.resolve_and_stat_batch(&dispatch, opts, &op_ctx(root)).await }.into_iter();
        out.extend(slice.iter().zip(pre).map(|(u, p)| p.and_then(|()| check_item(batch.next(), u))));
      } else {
        let mut batch = m.provider.resolve_and_stat_batch(slice, opts, &op_ctx(root)).await.into_iter();
        out.extend(slice.iter().map(|u| check_item(batch.next(), u)));
      }
    }
    Ok(out)
  }
  fn open_read(&self, url: &Url, range: Option<(Option<i64>, Option<i64>)>, if_match: Option<String>) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
    self.check_policy(url, FsPermissionSet::READ, "read")?;
    let mount = self.route(url)?;
    mount.require_op(|o| o.read, "read", url)?;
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
        let s = p.stat(url.clone(), true, &ctx).await.map_err(|e| redact_err(policy.as_deref(), e, &req_url, FsPermissionSet::READ, "read"))?;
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
      p.read(url, ReadOptions { start, end, if_match: if native { if_match } else { None } }, &ctx).await.map_err(|e| redact_err(policy.as_deref(), e, &req_url, FsPermissionSet::READ, "read"))
    })
  }
  async fn write_source(&self, url: &Url, source: WriteSource, opts: WriteOptions) -> FsResult<WriteResult> {
    self.check_policy(url, FsPermissionSet::WRITE, "write")?;
    validate_write_opts(&opts, url)?;
    let mount = self.route(url)?;
    mount.require_op(|o| o.write, "write", url)?;
    let (p, caps, ops) = (mount.provider.as_ref(), mount.provider.capabilities(), mount.provider.supported_ops());
    ensure(!opts.append || caps.append, || not_sup(url, "append not supported"))?;
    ensure(!opts.exclusive || caps.exclusive, || not_sup(url, "exclusive write not supported"))?;
    let staged = opts.atomic && !caps.atomic;
    ensure(!staged || (!opts.exclusive && caps.exclusive && ops.rename && ops.remove), || not_sup(url, "atomic write not supported"))?;
    let native = opts.if_match.is_some() && !staged && caps.conditional.write;
    ensure(opts.if_match.is_none() || native || has_ver_stat(p), || not_sup(url, "conditional write not supported"))?;
    let body = match source {
      WriteSource::Bytes(b) => WriteBody::Bytes(b),
      WriteSource::Stream(s) => WriteBody::Stream(Arc::new(Mutex::new(StreamSlot { stream: Some(s), polled: false }))),
    };
    let if_match = opts.if_match;
    let mut fwd = WriteOptions { atomic: opts.atomic && !staged, if_match: if native { if_match.clone() } else { None }, ..opts };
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
        return p.write(url.clone(), body.into_stream(), fwd, &OpContext::confined(root)).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
      }
    }
    let canon = self.resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", !opts.exclusive).await?;
    let canon_ctx = op_ctx(conf_root(self.policy.as_deref(), &canon, url, FsPermissionSet::WRITE, "write")?);
    if !staged && !(opts.exclusive && ops.realpath) {
      if if_match.is_some() && !native {
        check_ver(p, &mount.prefix, &canon, if_match.as_deref(), true, &canon_ctx).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"))?;
        ensure(!is_dir_url(&canon), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
      }
      return p.write(canon, body.into_stream(), fwd, &canon_ctx).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
    }
    let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
    let (dest, stats) = resolve_write_target(&canon, &mount.prefix, p, &owns, staged, opts.exclusive, &canon_ctx).await.map_err(|err| {
      if err.code == FsErrorCode::NotFound && if_match.is_some() {
        fserr(FsErrorCode::VersionMismatch, url, format!("missing {url}"))
      } else {
        self.redact_policy_err(err, url, FsPermissionSet::WRITE, "write")
      }
    })?;
    let dest_root = conf_root(self.policy.as_deref(), &dest, url, FsPermissionSet::WRITE, "write")?;
    if let Some(ref exp) = if_match {
      match_version(&dest, stats.as_ref(), exp, &mount.prefix)?;
    }
    ensure(!is_dir_url(&dest) && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Directory), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
    ensure(!(opts.exclusive && stats.is_some()), || fserr(FsErrorCode::AlreadyExists, &dest, "file exists"))?;
    let dest_ctx = op_ctx(dest_root.clone());
    if !staged {
      return p.write(dest, body.into_stream(), fwd, &dest_ctx).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
    }
    validate_atomic_target(stats.as_ref(), url, &dest, opts.exclusive)?;
    (fwd.exclusive, fwd.mode) = (true, opts.mode.or_else(|| stats.as_ref().and_then(|s| s.mode)));
    let (mut temp, mut temp_root) = (None, None);
    for attempt in 0..ATOMIC_TEMP_ATTEMPTS {
      let cand = temporary_url(&dest, None)?;
      ensure(owns(&cand), || not_sup(url, "cannot stage in mount"))?;
      let tr = conf_root(self.policy.as_deref(), &cand, url, FsPermissionSet::WRITE, "write")?;
      let tr_ctx = op_ctx(tr.clone());
      match p.write(cand.clone(), body.take(), fwd.clone(), &tr_ctx).await {
        Ok(_) => {
          (temp, temp_root) = (Some(cand), tr);
          break;
        }
        Err(e) if e.code == FsErrorCode::AlreadyExists && body.can_retry() && attempt + 1 < ATOMIC_TEMP_ATTEMPTS => {}
        Err(e) => {
          if e.code != FsErrorCode::AlreadyExists {
            let _ = p.remove(cand, false, &tr_ctx).await;
          }
          return Err(self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
        }
      }
    }
    let temp = temp.ok_or_else(|| fserr(FsErrorCode::AlreadyExists, url, "failed to allocate temporary file"))?;
    let rename_ctx = OpContext::confined_pair(temp_root.clone(), dest_root);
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
    commit.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"))
  }
  fn reroute_watchers(&self) {
    let (mut disp, mut conn) = (Vec::new(), Vec::new());
    {
      let FsState { mounts, watchers, .. } = &mut *write(&self.inner.state);
      watchers.retain(|_, (weak, mid)| {
        let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
          return false;
        };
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
    self.check_policy(&url, FsPermissionSet::WATCH, "watch")?;
    let mount = self.route(&url)?;
    mount.require_op(|o| o.watch, "watch", &url)?;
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
        .map_err(|e| self.redact_policy_err(e, &req_url, FsPermissionSet::WATCH, "watch"))?;
      ensure(pol.permits(&r, FsPermissionSet::WATCH), || denied(&req_url, format!("policy denied watch() for {req_url}")))?;
      url = r;
    }
    let w = Arc::new(Watcher::new(url, opts).with_policy(self.policy.clone()));
    let d = mount.provider.watch(Arc::clone(&w)).map_err(|e| self.redact_policy_err(e, &req_url, FsPermissionSet::WATCH, "watch"))?;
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
    w.set_unregister(Some(Box::new(move || {
      if let Some(i) = wi.upgrade() {
        write(&i.state).watchers.remove(&id);
      }
    })))
    .into_iter()
    .for_each(|u| u());
    Ok(w)
  }
  #[inline]
  pub fn watch(&self, p: impl Into<PathInput>) -> FsResult<Arc<Watcher>> {
    self.watch_with(p, WatchOptions::default())
  }
  pub fn watch_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    self.start_watcher(&mount, url, opts)
  }
  #[inline]
  pub async fn watch_async(&self, p: impl Into<PathInput>) -> FsResult<Arc<Watcher>> {
    self.watch_async_with(p, WatchOptions::default()).await
  }
  pub async fn watch_async_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    #[cfg(not(target_arch = "wasm32"))]
    return {
      let (fs, url_err) = (self.clone(), url.clone());
      tokio::task::spawn_blocking(move || fs.start_watcher(&mount, url, opts)).await.map_err(|e| fserr(FsErrorCode::Unknown, &url_err, format!("watch setup task failed: {e}")))?
    };
    #[cfg(target_arch = "wasm32")]
    self.start_watcher(&mount, url, opts)
  }
}

#[cfg(feature = "memory")]
pub mod memory {
  //! Pure-Rust in-memory virtual filesystem provider for Cordis.

  use crate::{
    BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsProvider, FsResult, MAX_LINKS,
    OpContext, RangeCapability, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, StatOptions, Stats, SupportedOps, TransferOptions, WatchDisposer, WatchEvent, WatchEventKind, Watcher,
    WriteResult, bytes_stream, clamp_range, ensure, ensure_trailing_slash, fserr, now_millis, percent_decode_segment, resolve_path,
  };
  use cordis_core::lock::{read, write};
  use futures_util::{StreamExt, stream};
  use serde::{Deserialize, Serialize};
  use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    ops::Bound,
    sync::{
      Arc, RwLock, Weak,
      atomic::{AtomicUsize, Ordering},
    },
  };
  use url::Url;

  // Resolution mode flags: (follow_leaf, allow_missing_leaf, deep_missing)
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

  fn nf(u: &Url) -> FsError {
    fserr(FsErrorCode::NotFound, u, "not found")
  }
  fn not_dir(u: &Url) -> FsError {
    fserr(FsErrorCode::NotADirectory, u, "not a directory")
  }
  fn is_dir(u: &Url) -> FsError {
    fserr(FsErrorCode::IsADirectory, u, "is a directory")
  }
  fn exists(u: &Url) -> FsError {
    fserr(FsErrorCode::AlreadyExists, u, "already exists")
  }
  fn ver_err(u: &Url) -> FsError {
    fserr(FsErrorCode::VersionMismatch, u, "version mismatch")
  }
  fn inv(u: &Url, msg: &str) -> FsError {
    FsError::invalid_path(Some(u.clone()), msg)
  }
  fn quota_err(u: &Url, what: &str) -> FsError {
    fserr(FsErrorCode::Unknown, u, format!("exceeds {what}"))
  }
  fn ready_fut<'a, T: Send + 'a>(res: FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
    Box::pin(std::future::ready(res))
  }
  fn has_children(t: &BTreeMap<Vec<String>, Node>, p: &[String]) -> bool {
    t.range::<[String], _>((Bound::Excluded(p), Bound::Unbounded)).next().is_some_and(|(k, _)| k.starts_with(p))
  }
  fn subtree_keys(t: &BTreeMap<Vec<String>, Node>, p: &[String]) -> Vec<Vec<String>> {
    t.range::<[String], _>((Bound::Included(p), Bound::Unbounded)).take_while(|(k, _)| k.starts_with(p)).map(|(k, _)| k.clone()).collect()
  }
  fn check_file_loc(loc: &Loc, has_im: bool) -> FsResult<()> {
    ensure(!loc.trail && !loc.segs.is_empty(), || if has_im { ver_err(&loc.url) } else { is_dir(&loc.url) })
  }
  type Notes = Vec<(Arc<Watcher>, WatchEvent)>;

  #[derive(Clone)]
  enum NodeKind {
    Dir,
    File(Vec<u8>),
    Symlink(String),
  }
  #[derive(Clone)]
  struct Node {
    kind: NodeKind,
    mtime: i64,
    mode: u32,
    version: String,
  }
  impl Node {
    fn dir(mtime: i64) -> Self {
      Self { kind: NodeKind::Dir, mtime, mode: 0o755, version: String::new() }
    }
    fn file(d: Vec<u8>, mtime: i64, mode: u32, version: String) -> Self {
      Self { kind: NodeKind::File(d), mtime, mode, version }
    }
    fn is_dir(&self) -> bool {
      matches!(self.kind, NodeKind::Dir)
    }
    fn is_symlink(&self) -> bool {
      matches!(self.kind, NodeKind::Symlink(_))
    }
    fn bytes(&self) -> usize {
      match &self.kind {
        NodeKind::Dir => 0,
        NodeKind::File(d) => d.len(),
        NodeKind::Symlink(t) => t.len(),
      }
    }
    fn entry_type(&self) -> EntryType {
      match &self.kind {
        NodeKind::Dir => EntryType::Directory,
        NodeKind::File(_) => EntryType::File,
        NodeKind::Symlink(_) => EntryType::Symlink,
      }
    }
    fn stats(&self) -> Stats {
      let (size, ver) = match &self.kind {
        NodeKind::File(d) => (d.len() as u64, Some(self.version.clone())),
        _ => (0, None),
      };
      Stats { entry_type: self.entry_type(), size, mtime_ms: self.mtime, mode: Some(self.mode), version: ver, dev: None, ino: None }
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
  }

  #[derive(Default)]
  struct State {
    roots: HashMap<String, BTreeMap<Vec<String>, Node>>,
    total_bytes: usize,
    total_entries: usize,
    symlink_count: usize,
    next_ver: u64,
    next_sub: u64,
    subs: HashMap<String, HashMap<Vec<String>, Vec<Sub>>>,
    claimed_credits: HashSet<(String, Vec<String>)>,
  }
  impl State {
    fn next_version(&mut self) -> String {
      self.next_ver += 1;
      format!("v{}", self.next_ver)
    }
    fn root_mut(&mut self, root: &str, now: i64) -> &mut BTreeMap<Vec<String>, Node> {
      self.roots.entry(root.to_owned()).or_insert_with(|| BTreeMap::from([(Vec::new(), Node::dir(now))]))
    }
    fn get(&self, root: &str, segs: &[String]) -> Option<&Node> {
      self.roots.get(root).and_then(|t| t.get(segs))
    }
    fn resolve_segs<'a>(&self, loc: &'a Loc, mode: (bool, bool, bool), q: Quotas) -> FsResult<Cow<'a, [String]>> {
      self.resolve_parts(&loc.root, &loc.segs, &loc.url, mode, q)
    }
    fn resolve_parts<'a>(&self, root: &str, segs: &'a [String], url: &Url, (follow_leaf, allow_missing, deep_missing): (bool, bool, bool), q: Quotas) -> FsResult<Cow<'a, [String]>> {
      if segs.is_empty() {
        return Ok(Cow::Borrowed(segs));
      }
      let Some(tree) = self.roots.get(root) else {
        return if deep_missing || (allow_missing && segs.len() == 1) { Ok(Cow::Borrowed(segs)) } else { Err(nf(url)) };
      };
      if self.symlink_count == 0 && !segs.iter().any(|s| s == "..") {
        ensure(segs.len() <= q.max_depth, || inv(url, "path too deep"))?;
        for s in segs {
          ensure(s.len() <= q.max_seg, || inv(url, "segment too long"))?;
        }
        if tree.contains_key(segs) {
          return Ok(Cow::Borrowed(segs));
        }
        if allow_missing && !deep_missing {
          if segs.len() == 1 {
            return Ok(Cow::Borrowed(segs));
          }
          match tree.get(&segs[..segs.len() - 1]) {
            Some(n) if n.is_dir() => return Ok(Cow::Borrowed(segs)),
            Some(_) => return Err(not_dir(url)),
            None => {}
          }
        }
        for i in 1..segs.len() {
          match tree.get(&segs[..i]) {
            Some(n) if !n.is_dir() => return Err(not_dir(url)),
            Some(_) => {}
            None => return if deep_missing { Ok(Cow::Borrowed(segs)) } else { Err(nf(url)) },
          }
        }
        return if deep_missing { Ok(Cow::Borrowed(segs)) } else { Err(nf(url)) };
      }
      let push_seg = |cur: &mut Vec<String>, s: String| -> FsResult<()> {
        if s == ".." {
          cur.pop();
          return Ok(());
        }
        ensure(s.len() <= q.max_seg, || inv(url, "segment too long"))?;
        cur.push(s);
        ensure(cur.len() <= q.max_depth, || inv(url, "path too deep"))
      };
      let (mut cur, mut idx, mut queue, mut links) = (Vec::with_capacity(segs.len()), 0usize, None::<VecDeque<String>>, 0usize);
      while let Some(seg) = match &mut queue {
        Some(q) => q.pop_front(),
        None => segs.get(idx).cloned().inspect(|_| idx += 1),
      } {
        let is_last = queue.as_ref().map_or(idx == segs.len(), VecDeque::is_empty);
        let is_parent = seg == "..";
        push_seg(&mut cur, seg)?;
        if is_parent {
          continue;
        }
        match tree.get(&cur) {
          Some(Node { kind: NodeKind::Symlink(target), .. }) if !is_last || follow_leaf => {
            ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
            links += 1;
            cur.pop();
            if target.starts_with('/') {
              cur.clear();
            }
            let pending = queue.get_or_insert_with(|| segs[idx..].iter().cloned().collect());
            let max_queue = q.max_depth.saturating_mul(4);
            let mut added = 0usize;
            for p in target.split('/').filter(|s| !s.is_empty() && *s != ".") {
              ensure(p == ".." || p.len() <= q.max_seg, || inv(url, "segment too long"))?;
              added += 1;
              ensure(pending.len().saturating_add(added) <= max_queue, || inv(url, "path too deep"))?;
            }
            for p in target.split('/').filter(|s| !s.is_empty() && *s != ".").rev() {
              pending.push_front(p.to_owned());
            }
          }
          Some(n) if !is_last && !n.is_dir() => return Err(not_dir(url)),
          Some(_) => {}
          None if is_last && allow_missing => return Ok(Cow::Owned(cur)),
          None if deep_missing => {
            match queue {
              Some(q) => q.into_iter().try_for_each(|rem| push_seg(&mut cur, rem))?,
              None => segs[idx..].iter().try_for_each(|rem| push_seg(&mut cur, rem.clone()))?,
            }
            return Ok(Cow::Owned(cur));
          }
          None => return Err(nf(url)),
        }
      }
      Ok(Cow::Owned(cur))
    }
  }

  fn segs_to_url(root: &str, segs: &[String], trail: bool) -> FsResult<Url> {
    let root_u = Url::parse(root).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
    let mut u = if segs.is_empty() { root_u } else { resolve_path(segs.to_vec(), Some(&root_u))? };
    if trail {
      ensure_trailing_slash(&mut u);
    }
    Ok(u)
  }
  fn reserve_budget(budget: &AtomicUsize, amount: usize, max_total: usize, url: &Url) -> FsResult<()> {
    if amount == 0 {
      return Ok(());
    }
    budget.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(amount).filter(|&n| n <= max_total)).map_err(|_| quota_err(url, "max_total_bytes")).map(|_| ())
  }
  fn reconcile_budget(budget: &AtomicUsize, max_total: usize, bd: isize, guard: Option<&mut BudgetGuard>, url: &Url) -> FsResult<()> {
    let reserved = guard.as_ref().map_or(0, |g| g.1);
    let (add, sub) = if bd >= 0 { (bd as usize, reserved) } else { (0, reserved.saturating_add(bd.unsigned_abs())) };
    if add > sub {
      reserve_budget(budget, add - sub, max_total, url)?;
    } else if sub > add {
      budget.fetch_sub(sub - add, Ordering::AcqRel);
    }
    if let Some(g) = guard {
      g.disarm();
    }
    Ok(())
  }
  struct BudgetGuard(Arc<AtomicUsize>, usize);
  impl BudgetGuard {
    fn new(b: &Arc<AtomicUsize>) -> Self {
      Self(Arc::clone(b), 0)
    }
    fn reserve_more(&mut self, amount: usize, max_total: usize, url: &Url) -> FsResult<()> {
      reserve_budget(&self.0, amount, max_total, url)?;
      self.1 += amount;
      Ok(())
    }
    fn disarm(&mut self) {
      self.1 = 0;
    }
    fn release(&mut self) {
      if self.1 > 0 {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
        self.1 = 0;
      }
    }
  }
  impl Drop for BudgetGuard {
    fn drop(&mut self) {
      self.release();
    }
  }
  struct CreditGuard {
    state: Arc<RwLock<State>>,
    key: Option<(String, Vec<String>)>,
  }
  impl CreditGuard {
    fn claim(state: &Arc<RwLock<State>>, loc: &Loc, wmode: (bool, bool, bool), quotas: Quotas) -> (Self, usize) {
      let mut st = write(state);
      let claimed = st.resolve_segs(loc, wmode, quotas).ok().and_then(|segs| {
        let bytes = st.get(&loc.root, &segs).filter(|n| matches!(n.kind, NodeKind::File(_))).map(Node::bytes).unwrap_or(0);
        if bytes == 0 {
          return None;
        }
        let key = (loc.root.clone(), segs.into_owned());
        st.claimed_credits.insert(key.clone()).then_some((key, bytes))
      });
      match claimed {
        Some((key, bytes)) => (Self { state: Arc::clone(state), key: Some(key) }, bytes),
        None => (Self { state: Arc::clone(state), key: None }, 0),
      }
    }
    fn release_with(&mut self, st: &mut State) {
      if let Some(key) = self.key.take() {
        st.claimed_credits.remove(&key);
      }
    }
  }
  impl Drop for CreditGuard {
    fn drop(&mut self) {
      if let Some(key) = self.key.take() {
        write(&self.state).claimed_credits.remove(&key);
      }
    }
  }
  fn locate(url: Url, q: Quotas) -> FsResult<Loc> {
    let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
    let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
    for raw in path.split('/').filter(|s| !s.is_empty()) {
      let dec = percent_decode_segment(raw, &url)?;
      ensure(dec.len() <= q.max_seg, || inv(&url, "segment too long"))?;
      segs.push(dec);
    }
    ensure(segs.len() <= q.max_depth, || inv(&url, "path too deep"))?;
    Ok(Loc { root, segs, trail, url })
  }
  fn check_quotas(st: &State, q: Quotas, bd: isize, ed: isize, flen: Option<usize>, url: &Url) -> FsResult<()> {
    ensure(!flen.is_some_and(|n| n > q.max_file), || quota_err(url, "max_file_bytes"))?;
    ensure(!(bd > 0 && st.total_bytes.saturating_add(bd as usize) > q.max_total), || quota_err(url, "max_total_bytes"))?;
    ensure(!(ed > 0 && st.total_entries.saturating_add(ed as usize) > q.max_entries), || quota_err(url, "max_entries"))
  }
  fn release_delta(st: &mut State, budget: &AtomicUsize, bd: isize, ed: isize) {
    debug_assert!(bd <= 0, "positive byte deltas must reserve via atomic CAS budget helper");
    (st.total_bytes, st.total_entries) = (st.total_bytes.saturating_add_signed(bd), st.total_entries.saturating_add_signed(ed));
    if bd < 0 {
      budget.fetch_sub(bd.unsigned_abs(), Ordering::AcqRel);
    }
  }
  fn touch_parent(tree: &mut BTreeMap<Vec<String>, Node>, segs: &[String], now: i64) {
    if let Some(p) = segs.split_last().and_then(|(_, par)| tree.get_mut(par)) {
      p.mtime = now;
    }
  }
  fn notify_subtree<'a>(st: &mut State, root: &str, items: impl IntoIterator<Item = (&'a [String], bool)>, root_segs: &[String], root_url: &Url, fk: WatchEventKind, dk: WatchEventKind) -> Notes {
    if !st.subs.contains_key(root) {
      return Vec::new();
    }
    let (Ok(root_u), mut n) = (Url::parse(root), Vec::new()) else {
      return Vec::new();
    };
    for (segs, is_dir) in items {
      let u = if segs == root_segs {
        root_url.clone()
      } else {
        let encoded: Vec<String> = segs.iter().map(|s| crate::encode_name(s)).collect();
        crate::append_encoded_segments(&root_u, &encoded, is_dir)
      };
      n.extend(notify(st, root, segs, &u, if is_dir { dk } else { fk }));
    }
    n
  }
  fn notify(st: &mut State, root: &str, segs: &[String], url: &Url, kind: WatchEventKind) -> Notes {
    let Some(by_prefix) = st.subs.get_mut(root) else {
      return Vec::new();
    };
    let mut out = Vec::new();
    for depth in 0..=segs.len() {
      let Some(bucket) = by_prefix.get_mut(&segs[..depth]) else {
        continue;
      };
      let mut rel_cache: Option<String> = None;
      bucket.retain(|sub| {
        let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else {
          return false;
        };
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

  pub struct MemoryFs {
    quotas: Quotas,
    budget: Arc<AtomicUsize>,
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
      Self { quotas, budget: Arc::new(AtomicUsize::new(0)), state: Arc::new(RwLock::new(State { next_sub: 1, ..Default::default() })) }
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
      type Stage = (HashMap<(String, Vec<String>), Option<Vec<u8>>>, Option<Url>, isize, isize);
      fn visit(q: Quotas, st: &State, acc: &mut Stage, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
        for (k, v) in tree {
          let url = if crate::is_url(k) {
            let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
            crate::assert_location(&u)?;
            u
          } else {
            resolve_path(k.as_str(), Some(base))?
          };
          let (loc, is_file) = (locate(url, q)?, matches!(v, MemoryTree::File(_)));
          acc.1.get_or_insert_with(|| loc.url.clone());
          let lookup = |pend: &HashMap<(String, Vec<String>), Option<Vec<u8>>>, r: &str, s: &[String]| {
            pend.get(&(r.to_owned(), s.to_vec())).map(|v| v.as_ref().map(Vec::len)).or_else(|| st.get(r, s).map(|n| (!n.is_dir()).then_some(n.bytes()))).or_else(|| s.is_empty().then_some(None))
          };
          for i in 1..loc.segs.len() + usize::from(!is_file) {
            match lookup(&acc.0, &loc.root, &loc.segs[..i]) {
              Some(None) => {}
              Some(Some(_)) => return Err(not_dir(&loc.url)),
              None => {
                acc.0.insert((loc.root.clone(), loc.segs[..i].to_vec()), None);
                acc.3 += 1;
              }
            }
          }
          match v {
            MemoryTree::File(data) => {
              check_file_loc(&loc, false)?;
              ensure(data.len() <= q.max_file, || quota_err(&loc.url, "max_file_bytes"))?;
              match lookup(&acc.0, &loc.root, &loc.segs) {
                Some(None) => return Err(is_dir(&loc.url)),
                Some(Some(prev)) => acc.2 += data.len() as isize - prev as isize,
                None => (acc.2, acc.3) = (acc.2 + data.len() as isize, acc.3 + 1),
              }
              acc.0.insert((loc.root, loc.segs), Some(data.clone()));
            }
            MemoryTree::Dir(children) => {
              if loc.segs.is_empty() {
                acc.0.entry((loc.root, loc.segs)).or_insert(None);
              }
              let mut sub = loc.url;
              ensure_trailing_slash(&mut sub);
              visit(q, st, acc, children, &sub)?;
            }
          }
        }
        Ok(())
      }
      let (now, mut st, mut acc) = (now_millis(), write(&self.state), Stage::default());
      visit(self.quotas, &st, &mut acc, tree, &base)?;
      let (stage, first_url, bd, ed) = acc;
      let err_url = first_url.as_ref().unwrap_or(&base);
      check_quotas(&st, self.quotas, bd, ed, None, err_url)?;
      let mut guard = BudgetGuard::new(&self.budget);
      if bd > 0 {
        guard.reserve_more(bd as usize, self.quotas.max_total, err_url)?;
      }
      for ((root, segs), data) in stage {
        match data {
          Some(bytes) => {
            let ver = st.next_version();
            if st.root_mut(&root, now).insert(segs, Node::file(bytes, now, 0o644, ver)).is_some_and(|old| old.is_symlink()) {
              st.symlink_count = st.symlink_count.saturating_sub(1);
            }
          }
          None => {
            st.root_mut(&root, now).entry(segs).or_insert_with(|| Node::dir(now));
          }
        }
      }
      self.commit_budget(&mut st, bd, ed, Some(&mut guard), err_url)?;
      Ok(())
    }
    fn commit_budget(&self, st: &mut State, bd: isize, ed: isize, guard: Option<&mut BudgetGuard>, url: &Url) -> FsResult<()> {
      reconcile_budget(&self.budget, self.quotas.max_total, bd, guard, url)?;
      (st.total_bytes, st.total_entries) = (st.total_bytes.saturating_add_signed(bd), st.total_entries.saturating_add_signed(ed));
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
    fn mutate_meta(&self, url: Url, use_ev_url: bool, f: impl FnOnce(&mut Node)) -> FsResult<()> {
      let loc = locate(url, self.quotas)?;
      self.with_write(|st| {
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
        let node = st.roots.get_mut(&loc.root).and_then(|t| t.get_mut(segs.as_ref())).ok_or_else(|| nf(&loc.url))?;
        let is_d = node.is_dir();
        ensure(!(loc.trail && !is_d), || not_dir(&loc.url))?;
        f(node);
        if matches!(node.kind, NodeKind::File(_)) {
          st.next_ver += 1;
          node.version = format!("v{}", st.next_ver);
        }
        let notes = if is_d {
          Vec::new()
        } else {
          let ev_u = if use_ev_url { Cow::Owned(loc.ev_url(&segs)) } else { Cow::Borrowed(&loc.url) };
          notify(st, &loc.root, &segs, &ev_u, WatchEventKind::Modify)
        };
        Ok(((), notes))
      })
    }
    fn commit_file(
      &self, st: &mut State, root: &str, segs: &[String], data: Vec<u8>, (mode, append, prev, guard): (u32, bool, Option<usize>, Option<&mut BudgetGuard>), (u, ev_u): (&Url, &Url),
    ) -> FsResult<(String, Notes)> {
      let (now, created, pb) = (now_millis(), prev.is_none(), prev.unwrap_or(0));
      let new_len = if append && !created { pb.saturating_add(data.len()) } else { data.len() };
      let (bd, ed) = (new_len as isize - pb as isize, isize::from(created));
      check_quotas(st, self.quotas, bd, ed, Some(new_len), u)?;
      self.commit_budget(st, bd, ed, guard, u)?;
      let ver = st.next_version();
      let tree = st.root_mut(root, now);
      if created {
        touch_parent(tree, segs, now);
      }
      let mut removed_symlink = false;
      if append
        && !created
        && let Some(node) = tree.get_mut(segs)
      {
        match &mut node.kind {
          NodeKind::File(buf) => buf.extend_from_slice(&data),
          _ => {
            removed_symlink = node.is_symlink();
            node.kind = NodeKind::File(data);
          }
        }
        (node.mtime, node.mode, node.version) = (now, mode, ver.clone());
      } else if tree.insert(segs.to_vec(), Node::file(data, now, mode, ver.clone())).is_some_and(|old| old.is_symlink()) {
        removed_symlink = true;
      }
      if removed_symlink {
        st.symlink_count = st.symlink_count.saturating_sub(1);
      }
      Ok((ver, notify(st, root, segs, ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
    }
    fn resolve_and_stat_one(&self, st: &State, url: Url, follow: bool) -> FsResult<ResolveAndStatResult> {
      let loc = locate(url, self.quotas)?;
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(ResolveAndStatResult { stats: Node::dir(now_millis()).stats(), url: segs_to_url(&loc.root, &[], loc.trail)? });
      }
      let fl = follow || loc.trail;
      let segs = st.resolve_segs(&loc, if fl { FOLLOW } else { NO_FOLLOW }, self.quotas)?;
      let node = st.get(&loc.root, &segs).ok_or_else(|| nf(&loc.url))?;
      ensure(!(loc.trail && !node.is_dir()), || not_dir(&loc.url))?;
      let canonical = if st.symlink_count == 0 && !loc.url.path().contains('%') && !loc.url.path().contains("//") && !loc.segs.iter().any(|s| s == "..") {
        loc.url
      } else {
        segs_to_url(&loc.root, &segs, loc.trail)?
      };
      Ok(ResolveAndStatResult { stats: node.stats(), url: canonical })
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
      Some(locate(url.clone(), self.quotas).and_then(|loc| read(&self.state).resolve_segs(&loc, DEEP, self.quotas).and_then(|s| segs_to_url(&loc.root, &s, loc.trail))))
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.read_op(url, |loc, st| {
        let segs = st.resolve_segs(&loc, FOLLOW_MISS, self.quotas)?;
        ensure(!(loc.trail && !segs.is_empty() && st.get(&loc.root, &segs).is_some_and(|n| !n.is_dir())), || not_dir(&loc.url))?;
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
        check_file_loc(&loc, has_im)?;
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound && has_im { ver_err(&loc.url) } else { e })?;
        let node = st.get(&loc.root, &segs).ok_or_else(|| if has_im { ver_err(&loc.url) } else { nf(&loc.url) })?;
        let NodeKind::File(data) = &node.kind else { return Err(if has_im { ver_err(&loc.url) } else { is_dir(&loc.url) }) };
        ensure(opts.if_match.as_ref().is_none_or(|exp| node.version == *exp), || ver_err(&loc.url))?;
        let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
        Ok(ReadResult { stream: bytes_stream(data[from as usize..to as usize].to_vec()), version: Some(node.version.clone()) })
      })
    }
    fn write(&self, url: Url, mut body: ByteStream, opts: TransferOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      Box::pin(async move {
        let (loc, has_im) = (locate(url, self.quotas)?, opts.if_match.is_some());
        check_file_loc(&loc, has_im)?;
        let wmode = if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS };
        let (mut credit_guard, mut credit) =
          if opts.append || opts.exclusive { (CreditGuard { state: Arc::clone(&self.state), key: None }, 0) } else { CreditGuard::claim(&self.state, &loc, wmode, self.quotas) };
        let (mut incoming, mut guard) = (Vec::new(), BudgetGuard::new(&self.budget));
        while let Some(c) = body.next().await.transpose()? {
          if c.is_empty() {
            continue;
          }
          ensure(incoming.len().saturating_add(c.len()) <= self.quotas.max_file, || quota_err(&loc.url, "max_file_bytes"))?;
          let need = c.len().saturating_sub(credit);
          credit = credit.saturating_sub(c.len());
          guard.reserve_more(need, self.quotas.max_total, &loc.url)?;
          incoming.extend_from_slice(&c);
        }
        self.with_write(|st| {
          credit_guard.release_with(st);
          st.root_mut(&loc.root, now_millis());
          let segs = st.resolve_segs(&loc, wmode, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound && has_im { ver_err(&loc.url) } else { e })?;
          ensure(!segs.is_empty(), || if has_im { ver_err(&loc.url) } else { is_dir(&loc.url) })?;
          let prev = st.get(&loc.root, &segs);
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev, Some(n) if matches!(n.kind, NodeKind::File(_)) && n.version == *exp)), || ver_err(&loc.url))?;
          ensure(!(opts.exclusive && prev.is_some()), || exists(&loc.url))?;
          ensure(!prev.is_some_and(Node::is_dir), || is_dir(&loc.url))?;
          let (prev_bytes, prev_mode) = (prev.map(Node::bytes), prev.map(|p| p.mode));
          let (mode, ev_url) = (opts.mode.or(prev_mode).unwrap_or(0o644) & 0o7777, loc.ev_url(&segs));
          let (ver, notes) = self.commit_file(st, &loc.root, &segs, incoming, (mode, opts.append, prev_bytes, Some(&mut guard)), (&loc.url, &ev_url))?;
          Ok((WriteResult { version: Some(ver) }, notes))
        })
      })
    }
    fn copy(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      self.write_op(src, |sl, st| {
        let dl = locate(dest, self.quotas)?;
        check_file_loc(&sl, false)?;
        check_file_loc(&dl, false)?;
        let s_segs = st.resolve_segs(&sl, FOLLOW, self.quotas)?;
        let sn = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&sl.url))?;
        let NodeKind::File(ref bytes) = sn.kind else { return Err(is_dir(&sl.url)) };
        let (data, mode) = (bytes.clone(), sn.mode);
        st.root_mut(&dl.root, now_millis());
        let d_segs = st.resolve_segs(&dl, FOLLOW_MISS, self.quotas)?;
        ensure(!d_segs.is_empty(), || is_dir(&dl.url))?;
        let prev = st.get(&dl.root, &d_segs);
        ensure(!prev.is_some_and(Node::is_dir), || is_dir(&dl.url))?;
        let (prev_bytes, len) = (prev.map(Node::bytes), data.len() as u64);
        Ok((len, self.commit_file(st, &dl.root, &d_segs, data, (mode, false, prev_bytes, None), (&dl.url, &dl.url))?.1))
      })
    }
    fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(link, |loc, st| {
        check_file_loc(&loc, false)?;
        ensure(!target.is_empty(), || inv(&loc.url, "empty symlink target"))?;
        ensure(target.len() <= Self::MAX_SYMLINK_TARGET_BYTES, || inv(&loc.url, "symlink target too long"))?;
        let now = now_millis();
        st.root_mut(&loc.root, now);
        let segs = st.resolve_segs(&loc, NO_FOLLOW_MISS, self.quotas)?;
        ensure(!segs.is_empty(), || is_dir(&loc.url))?;
        ensure(st.get(&loc.root, &segs).is_none(), || exists(&loc.url))?;
        let bd = target.len() as isize;
        check_quotas(st, self.quotas, bd, 1, Some(target.len()), &loc.url)?;
        let mut guard = BudgetGuard::new(&self.budget);
        guard.reserve_more(target.len(), self.quotas.max_total, &loc.url)?;
        let tree = st.root_mut(&loc.root, now);
        touch_parent(tree, &segs, now);
        tree.insert(segs.to_vec(), Node { kind: NodeKind::Symlink(target), mtime: now, mode: 0o777, version: String::new() });
        st.symlink_count += 1;
        self.commit_budget(st, bd, 1, Some(&mut guard), &loc.url)?;
        Ok(((), notify(st, &loc.root, &segs, &loc.url, WatchEventKind::Create)))
      })
    }
    fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      self.read_op(url, |loc, st| {
        ensure(!loc.trail, || not_dir(&loc.url))?;
        let segs = st.resolve_segs(&loc, NO_FOLLOW, self.quotas)?;
        match &st.get(&loc.root, &segs).ok_or_else(|| nf(&loc.url))?.kind {
          NodeKind::Symlink(t) => Ok(t.clone()),
          _ => Err(inv(&loc.url, "not a symlink")),
        }
      })
    }
    fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, false, |n| n.mode = mode & 0o7777))
    }
    fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        check_file_loc(&loc, false)?;
        let new_len = usize::try_from(len).ok().filter(|&n| n <= self.quotas.max_file && isize::try_from(n).is_ok()).ok_or_else(|| quota_err(&loc.url, "max_file_bytes"))?;
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
        ensure(!segs.is_empty(), || is_dir(&loc.url))?;
        let NodeKind::File(ref d) = st.get(&loc.root, &segs).ok_or_else(|| nf(&loc.url))?.kind else { return Err(is_dir(&loc.url)) };
        let bd = new_len as isize - d.len() as isize;
        check_quotas(st, self.quotas, bd, 0, Some(new_len), &loc.url)?;
        let mut guard = BudgetGuard::new(&self.budget);
        if bd > 0 {
          guard.reserve_more(bd as usize, self.quotas.max_total, &loc.url)?;
        }
        let (now, ver) = (now_millis(), st.next_version());
        let node = st.roots.get_mut(&loc.root).and_then(|t| t.get_mut(segs.as_ref())).ok_or_else(|| nf(&loc.url))?;
        if let NodeKind::File(ref mut buf) = node.kind {
          buf.resize(new_len, 0);
        }
        (node.mtime, node.version) = (now, ver);
        self.commit_budget(st, bd, 0, Some(&mut guard), &loc.url)?;
        let ev_url = loc.ev_url(&segs);
        Ok(((), notify(st, &loc.root, &segs, &ev_url, WatchEventKind::Modify)))
      })
    }
    fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, true, |n| times.modified_ms.into_iter().for_each(|m| n.mtime = m)))
    }
    fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(src, |sl, st| {
        let dl = locate(dest, self.quotas)?;
        ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
        ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
        let (now, s_segs, d_segs) = (now_millis(), st.resolve_segs(&sl, NO_FOLLOW, self.quotas)?, st.resolve_segs(&dl, NO_FOLLOW_MISS, self.quotas)?);
        ensure(!s_segs.is_empty() && !d_segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
        let src_dir = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&sl.url))?.is_dir();
        ensure(!((sl.trail || dl.trail) && !src_dir), || not_dir(if sl.trail { &sl.url } else { &dl.url }))?;
        if s_segs == d_segs {
          return Ok(((), Vec::new()));
        }
        ensure(!d_segs.starts_with(&s_segs), || inv(&dl.url, "cannot rename into self"))?;
        let has_dst = st.roots.get(&dl.root).and_then(|t| t.get(d_segs.as_ref()).map(|dn| (t, dn))).map_or(Ok(false), |(tree, dn)| -> FsResult<bool> {
          ensure(dn.is_dir() == src_dir, || if dn.is_dir() { is_dir(&dl.url) } else { not_dir(&dl.url) })?;
          ensure(!(dn.is_dir() && has_children(tree, &d_segs)), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
          Ok(true)
        })?;
        let (mut bd, mut ed, mut sym_removed, mut moved) = (0isize, 0isize, 0usize, Vec::new());
        let tree = st.roots.get_mut(&sl.root).ok_or_else(|| nf(&sl.url))?;
        let keys = if src_dir { subtree_keys(tree, &s_segs) } else { vec![s_segs.to_vec()] };
        ensure(!keys.iter().any(|k| d_segs.len() + k.len() - s_segs.len() > self.quotas.max_depth), || inv(&dl.url, "depth exceeds max_path_depth"))?;
        if has_dst && let Some(old) = tree.remove(d_segs.as_ref()) {
          (bd, ed) = (-(old.bytes() as isize), -1);
          sym_removed += usize::from(old.is_symlink());
        }
        for k in keys {
          if let Some(node) = tree.remove(&k) {
            let nk = [d_segs.as_ref(), &k[s_segs.len()..]].concat();
            if src_dir {
              moved.push((k, nk.clone(), node.is_dir()));
            }
            tree.insert(nk, node);
          }
        }
        touch_parent(tree, &s_segs, now);
        touch_parent(tree, &d_segs, now);
        st.symlink_count = st.symlink_count.saturating_sub(sym_removed);
        release_delta(st, &self.budget, bd, ed);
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
        let (now, segs) = (now_millis(), st.resolve_segs(&loc, NO_FOLLOW, self.quotas)?);
        ensure(!segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
        let dir = st.get(&loc.root, &segs).ok_or_else(|| nf(&loc.url))?.is_dir();
        ensure(!(loc.trail && !dir), || not_dir(&loc.url))?;
        let (mut bd, mut ed, mut sym_removed, mut removed) = (0isize, 0isize, 0usize, Vec::new());
        let tree = st.roots.get_mut(&loc.root).ok_or_else(|| nf(&loc.url))?;
        ensure(!(dir && !recursive && has_children(tree, &segs)), || fserr(FsErrorCode::DirectoryNotEmpty, &loc.url, "dir not empty"))?;
        for k in if dir && recursive { subtree_keys(tree, &segs) } else { vec![segs.to_vec()] } {
          if let Some(old) = tree.remove(&k) {
            (bd, ed) = (bd - old.bytes() as isize, ed - 1);
            sym_removed += usize::from(old.is_symlink());
            if dir && recursive {
              removed.push((k, old.is_dir()));
            }
          }
        }
        touch_parent(tree, &segs, now);
        st.symlink_count = st.symlink_count.saturating_sub(sym_removed);
        release_delta(st, &self.budget, bd, ed);
        let notes = if dir && recursive {
          notify_subtree(st, &loc.root, removed.iter().rev().map(|(k, d)| (k.as_slice(), *d)), &segs, &loc.url, WatchEventKind::Remove, WatchEventKind::RemoveDir)
        } else {
          notify(st, &loc.root, &segs, &loc.url, if dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })
        };
        Ok(((), notes))
      })
    }
    fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.read_op(url, |loc, st| {
        if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
          return Ok(Node::dir(now_millis()).stats());
        }
        let segs = st.resolve_segs(&loc, if follow || loc.trail { FOLLOW } else { NO_FOLLOW }, self.quotas)?;
        let node = st.get(&loc.root, &segs).ok_or_else(|| nf(&loc.url))?;
        ensure(!(loc.trail && !node.is_dir()), || not_dir(&loc.url))?;
        Ok(node.stats())
      })
    }
    fn resolve_and_stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      let st = read(&self.state);
      ready_fut(self.resolve_and_stat_one(&st, url, follow))
    }
    fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, _ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
      let st = read(&self.state);
      let out = urls.iter().map(|u| self.resolve_and_stat_one(&st, u.clone(), opts.follow)).collect();
      Box::pin(std::future::ready(out))
    }
    fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      self.read_op(url, |loc, st| {
        if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
          return Ok(Box::pin(stream::empty()) as DirEntryStream);
        }
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
        ensure(st.get(&loc.root, &segs).ok_or_else(|| nf(&loc.url))?.is_dir(), || not_dir(&loc.url))?;
        let tree = st.roots.get(&loc.root).ok_or_else(|| nf(&loc.url))?;
        let (depth, mut entries, mut bound, mut use_bound) = (segs.len(), Vec::new(), Vec::<String>::new(), false);
        'scan: loop {
          let start = if use_bound { Bound::Included(bound.as_slice()) } else { Bound::Excluded(segs.as_ref()) };
          for (k, n) in tree.range::<[String], _>((start, Bound::Unbounded)) {
            if !k.starts_with(segs.as_ref()) {
              break 'scan;
            }
            if k.len() == depth + 1 {
              entries.push(Ok(DirEntry { name: k[depth].clone(), entry_type: n.entry_type() }));
            } else {
              if bound.is_empty() {
                bound.reserve_exact(depth + 1);
                bound.extend(segs.iter().cloned());
                bound.push(String::new());
              }
              let slot = &mut bound[depth];
              slot.clear();
              slot.push_str(&k[depth]);
              slot.push('\0');
              use_bound = true;
              continue 'scan;
            }
          }
          break;
        }
        Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
      })
    }
    fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.write_op(url, |loc, st| {
        let now = now_millis();
        st.root_mut(&loc.root, now);
        if loc.segs.is_empty() {
          return if recursive { Ok(((), Vec::new())) } else { Err(exists(&loc.url)) };
        }
        let (segs, to_add) = if !recursive {
          let segs = st.resolve_segs(&loc, NO_FOLLOW_MISS, self.quotas)?.into_owned();
          ensure(st.get(&loc.root, &segs).is_none(), || exists(&loc.url))?;
          (segs.clone(), vec![segs])
        } else {
          let (mut cur, mut to_add) = (Vec::new(), Vec::new());
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            cur.push(seg.clone());
            ensure(cur.len() <= self.quotas.max_depth, || inv(&loc.url, "path too deep"))?;
            if !to_add.is_empty() {
              to_add.push(cur.clone());
              continue;
            }
            match st.get(&loc.root, &cur) {
              Some(Node { kind: NodeKind::Symlink(_), .. }) => {
                let res = st.resolve_parts(&loc.root, &cur, &loc.url, FOLLOW, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound { exists(&loc.url) } else { e })?.into_owned();
                match st.get(&loc.root, &res) {
                  Some(t) if t.is_dir() && is_last => return Ok(((), Vec::new())),
                  Some(t) if t.is_dir() => cur = res,
                  Some(_) => return Err(if is_last { exists(&loc.url) } else { not_dir(&loc.url) }),
                  None => return Err(exists(&loc.url)),
                }
              }
              Some(n) if is_last => return if n.is_dir() { Ok(((), Vec::new())) } else { Err(exists(&loc.url)) },
              Some(n) if n.is_dir() => {}
              Some(_) => return Err(not_dir(&loc.url)),
              None => to_add.push(cur.clone()),
            }
          }
          (cur, to_add)
        };
        let ed = to_add.len() as isize;
        check_quotas(st, self.quotas, 0, ed, None, &loc.url)?;
        let tree = st.root_mut(&loc.root, now);
        if let Some(first) = to_add.first() {
          touch_parent(tree, first, now);
        }
        to_add.into_iter().for_each(|p| _ = tree.insert(p, Node::dir(now)));
        release_delta(st, &self.budget, 0, ed);
        Ok(((), notify(st, &loc.root, &segs, &loc.url, WatchEventKind::CreateDir)))
      })
    }
  }
}
