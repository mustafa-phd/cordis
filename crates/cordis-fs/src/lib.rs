//! Pure-Rust virtual filesystem core and built-in providers (`local`, `memory`) for Cordis.

#[cfg(any(not(target_arch = "wasm32"), feature = "local"))]
pub mod local;

pub use entry::{
  DirEntry, EntryType, FileTimes, MkdirOptions, ReadOptions, ReaddirEntry, RealpathResult, RemoveOptions, ResolveAndStatResult, StatOptions, Stats, TransferOptions, VersionedText, WalkEntry,
  WalkOptions, WriteOptions, WriteResult, now_millis,
};
pub use error::{FsError, FsErrorCode, FsResult};
pub use filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
pub use glob::{GlobError, GlobMatcher, GlobPattern};
pub use intercept::{FsIntercept, FsInterceptRule, FsPermissionSet, FsPolicy};
#[cfg(feature = "local")]
pub use local::LocalFs;
#[cfg(not(target_arch = "wasm32"))]
pub use local::safe_open::{
  self, SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in, open_file_nofollow_in_dir,
};
#[cfg(feature = "memory")]
pub use memory::{MemoryFs, MemoryTree};
pub use provider::{
  BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, DirEntryStream, FsProvider, OpContext, RangeCapability, ReadResult, SupportedOps, bytes_stream, collect_stream, empty_stream,
};
pub use watcher::{ChangeListener, ErrorListener, EventListener, ReadyListener, WatchDisposer, WatchEvent, WatchEventKind, WatchOptions, Watcher};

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
  path::PathBuf,
  pin::Pin,
  task::{Context, Poll},
};
use url::Url;

const ATOMIC_TEMP_ATTEMPTS: usize = 16;
const ATOMIC_RENAME_RETRIES: usize = 10;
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
pub fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
  let raw = url.path().rsplit('/').next().unwrap_or(url.path());
  let leaf = percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned());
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
    let raw = self.url.path().trim_end_matches('/').rsplit('/').next().unwrap_or("");
    percent_decode_segment(raw, &self.url).unwrap_or_else(|_| raw.to_owned())
  }
  pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
    Self { fs: self.fs.clone(), url: self.url.clone(), range: Some((start, end)) }
  }
  pub fn stream(&self, if_match: Option<String>) -> FsResult<ByteStream> {
    self.fs.read_stream(&self.url, self.range, if_match)
  }
  pub async fn bytes(&self, if_match: Option<String>) -> FsResult<Vec<u8>> {
    collect_stream(self.stream(if_match)?).await
  }
  pub async fn text(&self, if_match: Option<String>) -> FsResult<String> {
    Ok(decode_utf8_strip_bom(self.bytes(if_match).await?))
  }
  pub async fn text_with_version(&self, if_match: Option<String>) -> FsResult<VersionedText> {
    let r = self.fs.open_read(&self.url, self.range, if_match)?.await?;
    Ok(VersionedText { text: decode_utf8_strip_bom(collect_stream(r.stream).await?), version: r.version })
  }
  fn reject_slice(&self, action: &str) -> FsResult<()> {
    ensure(self.range.is_none(), || inv_path(&self.url, format!("cannot {action} a slice")))
  }
  pub async fn write(&self, data: impl Into<WriteSource>, opts: WriteOptions) -> FsResult<WriteResult> {
    self.reject_slice("write")?;
    self.fs.write_source(&self.url, data.into(), opts).await
  }
  pub async fn append(&self, data: impl Into<WriteSource>, mut opts: WriteOptions) -> FsResult<WriteResult> {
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
  use super::{FsResult, normalize_prefix, path_prefix_match};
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
          let mut out = Vec::<FsInterceptRule>::new();
          for (na, pa) in lhs.iter().filter_map(|a| normalize_prefix(&a.prefix, true, "intercept").ok().map(|n| (n, a.permissions))) {
            for (nb, pb) in rhs.iter().filter_map(|b| normalize_prefix(&b.prefix, true, "intercept").ok().map(|n| (n, b.permissions))) {
              let perms = pa & pb;
              let p = if perms.is_empty() {
                continue;
              } else if prefix_contains(&na, &nb) {
                nb
              } else if prefix_contains(&nb, &na) {
                na.clone()
              } else {
                continue;
              };
              if let Some(r) = out.iter_mut().find(|r| r.prefix == p) {
                r.permissions |= perms;
              } else {
                out.push(FsInterceptRule::new(p, perms));
              }
            }
          }
          Some(out)
        }
      };
      Self { rules, base_url }
    }
  }
  fn trim_prefix_key(s: &str) -> &str {
    let min_len = s.find(':').map_or(0, |c| match s[c + 1..].strip_prefix("//") {
      Some(after) => after.find('/').map_or(s.len(), |rel| c + 4 + rel),
      None => c + 1 + usize::from(s[c + 1..].starts_with('/')),
    });
    &s[..s.trim_end_matches('/').len().max(min_len)]
  }
  fn prefix_contains(outer: &str, inner: &str) -> bool {
    if outer.is_empty() || inner.is_empty() {
      outer.is_empty()
    } else if let Some(os) = outer.strip_suffix(':') {
      inner.strip_suffix(':').map_or_else(|| inner.split(':').next() == Some(os), |s| s == os)
    } else if inner.ends_with(':') {
      false
    } else {
      let (o, i) = (trim_prefix_key(outer), trim_prefix_key(inner));
      if o.ends_with('/') { i.starts_with(o) } else { path_prefix_match(o, i) }
    }
  }
  #[derive(Debug, Clone, Default)]
  struct PolicyNode {
    perms: FsPermissionSet,
    prefix: Option<String>,
    children: HashMap<String, PolicyNode>,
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
  #[derive(Debug, Clone)]
  pub struct FsPolicy {
    intercept: FsIntercept,
    unrestricted: bool,
    catch_all: FsPermissionSet,
    schemes: HashMap<String, FsPermissionSet>,
    prefixes: HashMap<String, PolicyNode>,
  }
  impl FsPolicy {
    pub fn compile(intercept: FsIntercept) -> FsResult<Self> {
      let (mut norm, mut seen, unrestricted) = (Vec::<FsInterceptRule>::new(), HashMap::<String, usize>::new(), intercept.rules.is_none());
      let (mut catch_all, mut schemes, mut prefixes) = (FsPermissionSet::NONE, HashMap::new(), HashMap::<String, PolicyNode>::new());
      if let Some(raw) = &intercept.rules {
        for r in raw {
          let p = normalize_prefix(&r.prefix, true, "intercept")?;
          if let Some(&idx) = seen.get(&p) {
            norm[idx].permissions |= r.permissions;
          } else {
            seen.insert(p.clone(), norm.len());
            norm.push(FsInterceptRule::new(p, r.permissions));
          }
        }
        for r in norm.iter().filter(|r| !r.permissions.is_empty()) {
          if r.prefix.is_empty() {
            catch_all |= r.permissions;
          } else if let Some(sc) = r.prefix.strip_suffix(':') {
            *schemes.entry(sc.to_owned()).or_insert(FsPermissionSet::NONE) |= r.permissions;
          } else if let Some((sc, root_seg, tail)) = url_segments(&r.prefix) {
            let node = trie_segs(root_seg, tail).fold(prefixes.entry(sc.to_owned()).or_default(), |n, s| n.children.entry(s.to_owned()).or_default());
            node.perms |= r.permissions;
            node.prefix.get_or_insert_with(|| trim_prefix_key(&r.prefix).to_owned());
          }
        }
      }
      Ok(Self { intercept: FsIntercept { rules: intercept.rules.as_ref().map(|_| norm), base_url: intercept.base_url }, unrestricted, catch_all, schemes, prefixes })
    }
    pub fn intercept(&self) -> &FsIntercept {
      &self.intercept
    }
    fn base_perms(&self, sc: &str) -> FsPermissionSet {
      self.catch_all | self.schemes.get(sc).copied().unwrap_or(FsPermissionSet::NONE)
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
    pub fn permits(&self, url: &Url, req: FsPermissionSet) -> bool {
      self.unrestricted || req.is_empty() || self.base_perms(url.scheme()).contains(req) || self.match_trie(url, req).is_some()
    }
    pub(super) fn requires_local_confinement(&self, url: &Url, req: FsPermissionSet) -> bool {
      !self.unrestricted && !req.is_empty() && url.scheme() == "file" && !self.base_perms("file").contains(req)
    }
    pub fn confinement_root(&self, url: &Url, req: FsPermissionSet) -> Option<Url> {
      self.requires_local_confinement(url, req).then(|| self.match_trie(url, req)).flatten().and_then(|p| Url::parse(p).ok())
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
    pub fn emit_event(&self, ev: WatchEvent) {
      if (ev.url.as_str() != self.url.as_str() && is_temporary_file(ev.url.path().rsplit('/').next().unwrap_or("")))
        || self.policy.as_ref().is_some_and(|p| !p.permits(&ev.url, FsPermissionSet::WATCH))
      {
        return;
      }
      let (evs, chs) = {
        let s = read(&self.state);
        if s.closed {
          return;
        }
        (
          Self::collect_hooks(&s.hooks, |h| if let Hook::Event(f) = h { Some(Arc::clone(f)) } else { None }),
          if ev.is_file() { Self::collect_hooks(&s.hooks, |h| if let Hook::Change(f) = h { Some(Arc::clone(f)) } else { None }) } else { Vec::new() },
        )
      };
      evs.into_iter().for_each(|l| l(ev.clone()));
      chs.into_iter().for_each(|l| l(ev.url.clone()));
    }
    pub fn emit_ready(&self) {
      let ls = {
        let mut s = write(&self.state);
        if s.closed || s.ready {
          return;
        }
        s.ready = true;
        Self::collect_hooks(&s.hooks, |h| if let Hook::Ready(f) = h { Some(Arc::clone(f)) } else { None })
      };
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
      ls.into_iter().for_each(|l| l(err.clone()));
    }
    pub fn dispose(&self) {
      let (d, u, hooks) = {
        let mut s = write(&self.state);
        if s.closed {
          return;
        }
        s.closed = true;
        (s.disposer.take(), s.unregister.take(), std::mem::take(&mut s.hooks))
      };
      drop(hooks);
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
  const STACK_WORDS: usize = 8; // 512 bits -> zero heap allocations for paths up to 511 bytes
  type Ranges = Box<[(char, char)]>;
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
  enum Pat {
    Str(Box<str>),
    Any,
    Star,
    AnyStar,
    GlobPrefix,
    GlobSuffix,
    Bracket(Ranges, bool),
    Alt(Vec<Vec<Pat>>),
    Fail,
  }
  #[derive(Debug, Clone)]
  struct CompiledPat(Vec<Pat>);
  impl CompiledPat {
    fn matches(&self, text: &str, mode: StepMode) -> bool {
      match_seq(&self.0, text, mode)
    }
    fn prefix_dirs(&self) -> Vec<String> {
      pat_prefix_dirs(&self.0)
    }
    fn max_depth(&self) -> Option<usize> {
      Some(pat_max_slashes(&self.0)? + 1)
    }
    fn can_end_with_slash(&self) -> bool {
      pat_can_end_with_slash(&self.0)
    }
    fn first_segments(&self) -> Option<Vec<String>> {
      extract_first_segments(&self.0)
    }
    fn required_ext(&self) -> Option<String> {
      extract_required_ext(&self.0)
    }
    fn first_byte(&self) -> Option<u8> {
      extract_first_byte(&self.0)
    }
  }
  #[derive(Debug, Clone)]
  enum PatRepr {
    Lit(String),
    Compiled(CompiledPat),
  }
  #[derive(Debug, Clone)]
  pub struct GlobPattern(PatRepr);
  impl GlobPattern {
    pub fn compile(pat: &str) -> Self {
      let p = pat.trim_end_matches('/');
      Self(if let Some(lit) = as_literal(p, false) { PatRepr::Lit(lit) } else { PatRepr::Compiled(CompiledPat(parse_seq(p, p, false, 0, true, &mut 0, usize::MAX).unwrap())) })
    }
    pub fn matches(&self, path: &str) -> bool {
      let p = path.trim_start_matches('/');
      match &self.0 {
        PatRepr::Lit(l) => l == p,
        PatRepr::Compiled(pat) => pat.matches(p, StepMode::Exact),
      }
    }
  }
  #[derive(Debug, Clone, Default)]
  pub struct GlobMatcher {
    literals: HashSet<String>,
    literal_ancestors: HashSet<String>,
    dir_literals: HashSet<String>,
    patterns: Vec<CompiledPat>,
    seg_buckets: HashMap<String, Vec<usize>>,
    ext_buckets: HashMap<String, Vec<usize>>,
    byte_buckets: HashMap<u8, Vec<usize>>,
    fallback: Vec<usize>,
    has_trailing_slash_pat: bool,
    states: usize,
  }
  impl GlobMatcher {
    pub fn try_new(raw: &[String]) -> Result<Self, GlobError> {
      let mut m = Self::default();
      raw.iter().try_for_each(|r| m.push_raw(r))?;
      Ok(m)
    }
    pub fn new(raw: &[String]) -> Self {
      let mut m = Self::default();
      raw.iter().for_each(|r| _ = m.push_raw(r));
      m
    }
    fn check_buckets(&self, s: &str, mode: StepMode, check_all_exts: bool) -> bool {
      let any = |v: &[usize]| v.iter().any(|&i| self.patterns[i].matches(s, mode));
      self.seg_buckets.get(s.split('/').next().unwrap_or(s)).is_some_and(|v| any(v))
        || self.byte_buckets.get(&s.as_bytes()[0]).is_some_and(|v| any(v))
        || if check_all_exts {
          self.ext_buckets.values().any(|v| any(v))
        } else {
          mode == StepMode::Exact && s.rsplit('/').next().unwrap_or(s).rsplit_once('.').is_some_and(|(_, ext)| !ext.is_empty() && self.ext_buckets.get(ext).is_some_and(|v| any(v)))
        }
        || any(&self.fallback)
    }
    pub fn is_match(&self, path: &str) -> bool {
      let n = path.trim_start_matches('/');
      !n.is_empty() && (self.literals.contains(n) || self.check_buckets(n, StepMode::Exact, false))
    }
    pub(super) fn is_match_dir(&self, path: &str) -> bool {
      let n = path.trim_start_matches('/');
      !n.is_empty()
        && (self.literals.contains(n)
          || self.dir_literals.contains(n)
          || self.check_buckets(n, StepMode::Exact, false)
          || (self.has_trailing_slash_pat && self.check_buckets(n, StepMode::TrailingSlash, false)))
    }
    pub fn static_prefix_dirs(&self) -> Vec<String> {
      common_prefix(self.literals.iter().map(|l| split_valid_prefix_dirs(l.rsplit_once('/').map_or("", |(d, _)| d))).chain(self.patterns.iter().map(CompiledPat::prefix_dirs)))
    }
    pub fn max_depth(&self) -> Option<usize> {
      if self.literals.is_empty() && self.patterns.is_empty() {
        return Some(0);
      }
      let best = self.literals.iter().map(|l| l.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1).max().unwrap_or(0);
      self.patterns.iter().try_fold(best, |b, pat| Some(b.max(pat.max_depth()?)))
    }
    pub fn can_match_under(&self, dir_rel: &str) -> bool {
      let d = dir_rel.trim_matches('/');
      if d.is_empty() { !self.literals.is_empty() || !self.patterns.is_empty() } else { self.literal_ancestors.contains(d) || self.check_buckets(d, StepMode::Prefix, true) }
    }
    fn push_raw(&mut self, raw: &str) -> Result<(), GlobError> {
      let t = raw.trim_start_matches('/');
      if t.is_empty() {
        return Ok(());
      }
      if let Some(lit) = as_literal(t, true) {
        self.dir_literals.extend(lit.strip_suffix('/').filter(|s| !s.is_empty()).map(str::to_owned));
        insert_literal_ancestors(&mut self.literal_ancestors, &lit);
        self.literals.insert(lit);
        return Ok(());
      }
      let pat = CompiledPat(parse_seq(t, raw, true, 0, true, &mut self.states, MAX_EXPANDED)?);
      self.has_trailing_slash_pat |= pat.can_end_with_slash();
      let idx = self.patterns.len();
      if let Some(segs) = pat.first_segments() {
        segs.into_iter().for_each(|s| self.seg_buckets.entry(s).or_default().push(idx));
      } else if let Some(ext) = pat.required_ext() {
        self.ext_buckets.entry(ext).or_default().push(idx);
      } else if let Some(b) = pat.first_byte() {
        self.byte_buckets.entry(b).or_default().push(idx);
      } else {
        self.fallback.push(idx);
      }
      self.patterns.push(pat);
      Ok(())
    }
  }
  fn insert_literal_ancestors(ancestors: &mut HashSet<String>, lit: &str) {
    let mut end = lit.len();
    while let Some(pos) = lit[..end].rfind('/') {
      if pos > 0 {
        ancestors.insert(lit[..pos].to_owned());
      }
      end = pos;
    }
  }
  fn split_valid_prefix_dirs(dir: &str) -> Vec<String> {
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
  fn pat_prefix_dirs(seq: &[Pat]) -> Vec<String> {
    let (mut lead, mut idx) = (String::new(), 0);
    while let Some(Pat::Str(s)) = seq.get(idx) {
      lead.push_str(s);
      idx += 1;
    }
    if !lead.is_empty() {
      let dir = if matches!(seq.get(idx), Some(Pat::GlobSuffix)) && !lead.ends_with('/') { lead.as_str() } else { lead.rsplit_once('/').map_or("", |(d, _)| d) };
      return split_valid_prefix_dirs(dir);
    }
    if let Some(Pat::Alt(alts)) = seq.first()
      && !alts.is_empty()
    {
      return common_prefix(alts.iter().map(|a| pat_prefix_dirs(a)));
    }
    Vec::new()
  }
  fn pat_max_slashes(seq: &[Pat]) -> Option<usize> {
    seq.iter().try_fold(0usize, |acc, p| {
      Some(
        acc
          + match p {
            Pat::Str(s) => s.bytes().filter(|&b| b == b'/').count(),
            Pat::Any | Pat::Star | Pat::Bracket(..) | Pat::Fail => 0,
            Pat::AnyStar | Pat::GlobPrefix | Pat::GlobSuffix => return None,
            Pat::Alt(alts) => alts.iter().try_fold(0usize, |m, a| Some(m.max(pat_max_slashes(a)?)))?,
          },
      )
    })
  }
  fn pat_matches_empty(seq: &[Pat]) -> bool {
    seq.iter().all(|p| match p {
      Pat::Str(s) => s.is_empty(),
      Pat::Star | Pat::AnyStar | Pat::GlobPrefix | Pat::GlobSuffix => true,
      Pat::Any | Pat::Bracket(..) | Pat::Fail => false,
      Pat::Alt(alts) => alts.iter().any(|a| pat_matches_empty(a)),
    })
  }
  fn pat_can_end_with_slash(seq: &[Pat]) -> bool {
    for p in seq.iter().rev() {
      match p {
        Pat::Str(s) if s.ends_with('/') => return true,
        Pat::AnyStar | Pat::GlobPrefix | Pat::GlobSuffix => return true,
        Pat::Alt(alts) if alts.iter().any(|a| pat_can_end_with_slash(a)) => return true,
        Pat::Str(s) if s.is_empty() => {}
        Pat::Star => {}
        Pat::Alt(alts) if alts.iter().any(|a| pat_matches_empty(a)) => {}
        _ => return false,
      }
    }
    false
  }
  fn extract_first_segments(seq: &[Pat]) -> Option<Vec<String>> {
    match seq.first()? {
      Pat::Str(s) => s.split_once('/').map(|(first, _)| vec![first.to_owned()]).or_else(|| (matches!(seq.get(1), Some(Pat::GlobSuffix)) && !s.is_empty()).then(|| vec![(**s).to_owned()])),
      Pat::Alt(alts) if !alts.is_empty() && (matches!(seq.get(1), Some(Pat::Str(s)) if s.starts_with('/')) || matches!(seq.get(1), Some(Pat::GlobSuffix))) => alts
        .iter()
        .map(|a| match a.as_slice() {
          [Pat::Str(s)] if !s.contains('/') && !s.is_empty() => Some((**s).to_owned()),
          _ => None,
        })
        .collect(),
      _ => None,
    }
  }
  fn extract_required_ext(seq: &[Pat]) -> Option<String> {
    let Pat::Str(s) = seq.last()? else {
      return None;
    };
    let (_, ext) = s.rsplit_once('.')?;
    (!ext.is_empty() && !ext.contains('/')).then(|| ext.to_owned())
  }
  fn extract_first_byte(seq: &[Pat]) -> Option<u8> {
    if let Some(Pat::Str(s)) = seq.first() { s.as_bytes().first().copied() } else { None }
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
  fn parse_bracket(s: &str) -> Option<(Ranges, bool, usize)> {
    let mut it = s[1..].char_indices().peekable();
    let neg = it.next_if(|&(_, c)| c == '!' || c == '^').is_some();
    let (mut rs, mut first) = (Vec::new(), true);
    while let Some((idx, c)) = it.next() {
      if c == ']' && !first {
        return Some((rs.into_boxed_slice(), neg, 2 + idx));
      }
      first = false;
      let a = if c == '\\' { it.next()?.1 } else { c };
      let saved = it.clone();
      if it.next_if(|&(_, n)| n == '-').is_some()
        && let Some((_, ec)) = it.next_if(|&(_, n)| n != ']')
      {
        let b = if ec == '\\' { it.next()?.1 } else { ec };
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
      match b[i] {
        b'\\' => i = (i + 2).min(b.len()),
        b'[' => i += parse_bracket(&s[i..]).map_or(1, |(_, _, len)| len),
        b'{' => (nest, i) = (nest + 1, i + 1),
        b',' if nest == 0 => {
          alts.push(&s[start..i]);
          (start, i) = (i + 1, i + 1);
        }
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
  fn flush_lit(lit: &mut String, out: &mut Vec<Pat>) {
    if !lit.is_empty() {
      out.push(Pat::Str(std::mem::take(lit).into_boxed_str()));
    }
  }
  fn parse_seq(s: &str, pat: &str, braces: bool, depth: usize, at_start: bool, cost: &mut usize, cap: usize) -> Result<Vec<Pat>, GlobError> {
    let (s, mut i, mut out, mut lit) = (if at_start { s.trim_start_matches('/') } else { s }, 0, Vec::new(), String::new());
    let b = s.as_bytes();
    while i < b.len() {
      *cost = cost.saturating_add(1);
      if *cost > cap {
        return Err(GlobError::PatternTooComplex { pattern: pat.into(), max_states: cap });
      }
      let tok = match b[i] {
        b'\\' => {
          if let Some(ch) = s[i + 1..].chars().next() {
            i += 1 + ch.len_utf8();
            lit.push(ch);
            continue;
          }
          i += 1;
          Pat::Fail
        }
        b'{' if braces => match find_brace(&s[i..]) {
          Some((alts, len)) if depth < MAX_BRACE_DEPTH => {
            let at_head = at_start && i == 0;
            i += len;
            Pat::Alt(alts.into_iter().map(|a| parse_seq(a, pat, true, depth + 1, at_head, cost, cap)).collect::<Result<_, _>>()?)
          }
          Some(_) => return Err(GlobError::NestedBraceTooDeep { pattern: pat.into(), max_depth: MAX_BRACE_DEPTH }),
          None => {
            (i, _) = (i + 1, lit.push('{'));
            continue;
          }
        },
        b'/' if i + 3 == b.len() && &b[i..] == b"/**" => {
          i += 3;
          Pat::GlobSuffix
        }
        b'*' => {
          let (prev_slash, mut j) = (i == 0 || b[i - 1] == b'/', i);
          while j < b.len() && b[j] == b'*' {
            j += 1;
          }
          let is_ds = j - i == 2 && prev_slash && (j == b.len() || b[j] == b'/');
          i = j + usize::from(is_ds && j < b.len());
          if !is_ds {
            Pat::Star
          } else if i > j {
            Pat::GlobPrefix
          } else {
            Pat::AnyStar
          }
        }
        b'?' => {
          i += 1;
          Pat::Any
        }
        b'[' => match parse_bracket(&s[i..]) {
          Some((rs, neg, len)) => {
            i += len;
            Pat::Bracket(rs, neg)
          }
          None => {
            (i, _) = (i + 1, lit.push('['));
            continue;
          }
        },
        _ => {
          let ch = s[i..].chars().next().unwrap();
          (i, _) = (i + ch.len_utf8(), lit.push(ch));
          continue;
        }
      };
      flush_lit(&mut lit, &mut out);
      out.push(tok);
    }
    flush_lit(&mut lit, &mut out);
    Ok(out)
  }
  #[derive(Clone)]
  enum BitSet {
    Stack([u64; STACK_WORDS]),
    Heap(Vec<u64>),
  }
  impl BitSet {
    fn new(bits: usize) -> Self {
      let w = bits.div_ceil(64).max(1);
      if w <= STACK_WORDS { Self::Stack([0; STACK_WORDS]) } else { Self::Heap(vec![0; w]) }
    }
    fn words(&self) -> &[u64] {
      match self {
        Self::Stack(a) => a,
        Self::Heap(v) => v,
      }
    }
    fn words_mut(&mut self) -> &mut [u64] {
      match self {
        Self::Stack(a) => a,
        Self::Heap(v) => v,
      }
    }
    fn get(&self, i: usize) -> bool {
      (self.words()[i >> 6] & (1u64 << (i & 63))) != 0
    }
    fn set(&mut self, i: usize, v: bool) {
      let (m, w) = (1u64 << (i & 63), &mut self.words_mut()[i >> 6]);
      *w = if v { *w | m } else { *w & !m };
    }
    fn first_set(&self, limit: usize) -> Option<usize> {
      self.words().iter().enumerate().find_map(|(wi, &w)| (w != 0).then(|| (wi << 6) + w.trailing_zeros() as usize).filter(|&idx| idx < limit))
    }
  }
  #[derive(Clone, Copy, PartialEq, Eq)]
  enum StepMode {
    Exact,
    TrailingSlash,
    Prefix,
  }
  fn slice_eq(b: &[u8], start: usize, needle: &[u8], has_slash: bool) -> bool {
    let n = b.len();
    if start + needle.len() <= n { &b[start..start + needle.len()] == needle } else { has_slash && b[start..] == needle[..n - start] && needle[n - start] == b'/' }
  }
  fn fill_boundaries(cur: &mut BitSet, b: &[u8], from: usize, has_slash: bool) {
    b.iter().enumerate().skip(from).filter(|&(_, &byte)| (byte & 0xC0) != 0x80).for_each(|(j, _)| cur.set(j, true));
    if from <= b.len() {
      cur.set(b.len(), true);
    }
    if has_slash {
      cur.set(b.len() + 1, true);
    }
  }
  fn step(seq: &[Pat], text: &str, cur: &mut BitSet, mode: StepMode, past: &mut bool) {
    let (has_slash, is_prefix, b, blen) = (mode != StepMode::Exact, mode == StepMode::Prefix, text.as_bytes(), text.len());
    let total = blen + usize::from(has_slash);
    let byte_at = |idx: usize| if idx < blen { b[idx] } else { b'/' };
    for p in seq {
      let first = cur.first_set(total + 1);
      if first.is_none() && !(is_prefix && *past) {
        return;
      }
      match p {
        Pat::Str(s) if !s.is_empty() => {
          let (lb, m) = (s.as_bytes(), s.len());
          let next_past = is_prefix
            && (*past || cur.get(total) || first.is_some_and(|f| (f.max(total.saturating_sub(m) + 1)..total).any(|i| cur.get(i) && m > blen - i && lb[..blen - i] == b[i..] && lb[blen - i] == b'/')));
          if m > total {
            cur.words_mut().fill(0);
          } else {
            (0..=total - m).rev().for_each(|i| cur.set(i + m, cur.get(i) && slice_eq(b, i, lb, has_slash)));
            (0..m).for_each(|i| cur.set(i, false));
          }
          *past = next_past;
        }
        Pat::Str(_) => {}
        Pat::Any | Pat::Bracket(..) => {
          let can_past = matches!(p, Pat::Any) || matches!(p, Pat::Bracket(rs, neg) if *neg || rs.iter().any(|&(lo, hi)| lo != '/' || hi != '/'));
          let next_past = is_prefix && (*past || cur.get(total)) && can_past;
          cur.set(total, false);
          for i in (first.unwrap_or(total)..total).rev() {
            if !cur.get(i) {
              continue;
            }
            cur.set(i, false);
            if i < blen {
              let ch = text[i..].chars().next().unwrap();
              if ch != '/'
                && match p {
                  Pat::Bracket(rs, neg) => rs.iter().any(|&(lo, hi)| ch >= lo && ch <= hi) != *neg,
                  _ => true,
                }
              {
                cur.set(i + ch.len_utf8(), true);
              }
            }
          }
          *past = next_past;
        }
        Pat::Star => {
          *past |= is_prefix && cur.get(total);
          for i in first.unwrap_or(blen)..blen {
            if cur.get(i) && b[i] != b'/' {
              cur.set(i + if b[i] < 0x80 { 1 } else { text[i..].chars().next().unwrap().len_utf8() }, true);
            }
          }
        }
        Pat::AnyStar => {
          first.into_iter().for_each(|f| fill_boundaries(cur, b, f, has_slash));
          *past |= is_prefix;
        }
        Pat::GlobPrefix => {
          (first.unwrap_or(total)..total).filter(|&j| byte_at(j) == b'/').for_each(|j| cur.set(j + 1, true));
          *past |= is_prefix && cur.get(total);
        }
        Pat::GlobSuffix => {
          *past |= is_prefix && cur.get(total);
          if let Some(j) = (first.unwrap_or(total)..total).find(|&i| cur.get(i) && byte_at(i) == b'/') {
            fill_boundaries(cur, b, j + 1, has_slash);
            *past |= is_prefix;
          }
        }
        Pat::Alt(alts) => {
          let (mut acc, mut sub, mut acc_past) = (BitSet::new(total + 1), BitSet::new(total + 1), false);
          for alt in alts {
            sub.words_mut().copy_from_slice(cur.words());
            let mut sub_past = *past;
            step(alt, text, &mut sub, mode, &mut sub_past);
            acc.words_mut().iter_mut().zip(sub.words()).for_each(|(a, &bw)| *a |= bw);
            acc_past |= sub_past;
          }
          cur.words_mut().copy_from_slice(acc.words());
          *past = is_prefix && acc_past;
        }
        Pat::Fail => {
          cur.words_mut().fill(0);
          *past = false;
        }
      }
    }
  }
  fn match_seq(seq: &[Pat], text: &str, mode: StepMode) -> bool {
    let target = text.len() + usize::from(mode != StepMode::Exact);
    let (mut cur, mut past) = (BitSet::new(target + 1), false);
    cur.set(0, true);
    step(seq, text, &mut cur, mode, &mut past);
    if mode == StepMode::Prefix { past } else { cur.get(target) }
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
      rules.push((neg, base.join("/"), (base.len() < segs.len()).then(|| GlobPattern::compile(&segs.join("/")))));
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
  fn match_url(&self, url: &Url) -> Option<Mount> {
    let sc = url.scheme();
    if let Some(m) = self.catch_all.as_ref().or_else(|| self.schemes.get(sc)) {
      return Some(m.clone());
    }
    let (map, s) = (self.prefixes.get(sc)?, url.as_str());
    map.range::<str, _>((Bound::Unbounded, Bound::Included(s))).next_back().filter(|(k, _)| s.starts_with(k.as_str())).map(|(_, m)| m).or_else(|| map.get(&format!("{s}/"))).cloned()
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
fn redact_err(policy: Option<&FsPolicy>, mut err: FsError, requested: &Url, req: FsPermissionSet, op: &str) -> FsError {
  if let (Some(pol), Some(eu)) = (policy, &err.url)
    && !pol.permits(eu, req)
  {
    return denied(requested, format!("policy denied {op}()"));
  }
  if policy.is_some() && err.code == FsErrorCode::InterceptDenied {
    err.url = Some(Box::new(requested.clone()));
  }
  err
}
fn redact_pair_err(policy: Option<&FsPolicy>, mut err: FsError, src: (&Url, FsPermissionSet), dst: (&Url, FsPermissionSet), op: &str) -> FsError {
  if let (Some(pol), Some(eu)) = (policy, &err.url)
    && !pol.permits(eu, src.1)
    && !pol.permits(eu, dst.1)
  {
    return denied(src.0, format!("policy denied {op}()"));
  }
  if policy.is_some() && err.code == FsErrorCode::InterceptDenied {
    let fallback = match err.url.as_deref() {
      Some(eu) if eu == dst.0 => dst.0,
      _ => src.0,
    };
    err.url = Some(Box::new(fallback.clone()));
  }
  err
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
  url: Url,
  canon_url: Option<Url>,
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
    self.frame_dirs.push(WalkDirFrame { url, canon_url, rel_prefix: rel, depth: depth + 1, ignore_missing: false });
  }
  fn matches_entry(&self, rel: &str, depth: usize, is_dir: bool) -> bool {
    depth >= self.opts.min_depth && (!is_dir || self.opts.include_dirs) && self.matcher.as_ref().is_none_or(|m| m.is_match(rel))
  }
  fn visit_canon(&mut self, mut canon: Url) -> Option<Url> {
    ensure_trailing_slash(&mut canon);
    (self.permits_read(&canon) && self.visited.insert(canon.clone())).then_some(canon)
  }
  async fn stat_is_dir(&self, url: &Url, follow: bool) -> FsResult<Option<bool>> {
    match self.fs.stat(url, StatOptions { follow }).await {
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
      let canon_url = if self.opts.follow_symlinks { self.visit_canon(self.fs.realpath(&root_url).await?) } else { None };
      self.stack.push(WalkDirFrame { url: root_url, canon_url, rel_prefix: String::new(), depth: 1, ignore_missing: false });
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
      self.stack.push(WalkDirFrame { url: cur_dir_url, canon_url, rel_prefix: cur_rel, depth: 1 + prefix.len(), ignore_missing: true });
    }
    Ok(true)
  }
  async fn eval_entry(&mut self, frame_url: &Url, frame_canon: Option<&Url>, name: String, raw_type: EntryType, rel: String, depth: usize) -> FsResult<Option<WalkEntry>> {
    let is_dir = raw_type == EntryType::Directory;
    if self.is_excluded(&rel, is_dir) {
      return Ok(None);
    }
    let is_sym = raw_type == EntryType::Symlink && self.opts.follow_symlinks;
    let descend = (is_dir || is_sym) && self.can_descend(&rel, depth);
    let can_yield = self.matches_entry(&rel, depth, is_dir);
    if !descend && !can_yield && !(is_dir && self.opts.follow_symlinks) {
      return Ok(None);
    }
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
      if descend {
        self.push_dir(url.clone(), canon_child, rel.clone(), depth);
      }
      return Ok(can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth }));
    }
    let entry_type = if is_sym {
      let canon = match self.fs.realpath(&url).await {
        Ok(c) if self.permits_read(&c) => c,
        Ok(_) => return Ok(None),
        Err(e) if e.code == FsErrorCode::InterceptDenied => return Ok(None),
        Err(e) if e.code == FsErrorCode::NotFound => return Ok(can_yield.then_some(WalkEntry { url, relative_path: rel, entry_type: EntryType::Symlink, depth })),
        Err(e) => return Err(e),
      };
      let et = match self.fs.stat(&canon, StatOptions { follow: true }).await {
        Ok(st) => st.entry_type,
        Err(e) if e.code == FsErrorCode::InterceptDenied => return Ok(None),
        Err(e) if e.code == FsErrorCode::NotFound => EntryType::Symlink,
        Err(e) => return Err(e),
      };
      if et == EntryType::Directory {
        let Some(c) = (!self.is_excluded(&rel, true)).then(|| self.visit_canon(canon)).flatten() else {
          return Ok(None);
        };
        if descend {
          self.push_dir(url.clone(), Some(c), rel.clone(), depth);
        }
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
      if let Some((name, raw_type)) = self.pending.pop_front() {
        let f = self.cur_frame.as_ref().unwrap();
        let (frame_url, frame_canon, rel, depth) = (f.url.clone(), f.canon_url.clone(), if f.rel_prefix.is_empty() { name.clone() } else { format!("{}/{name}", f.rel_prefix) }, f.depth);
        match self.eval_entry(&frame_url, frame_canon.as_ref(), name, raw_type, rel, depth).await {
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
      let mut stream = match self.fs.readdir_stream(&frame.url).await {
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
fn compile_glob(patterns: &[String]) -> FsResult<GlobMatcher> {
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
  pub async fn read_bytes(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<Vec<u8>> {
    self.file(p)?.bytes(im).await
  }
  pub async fn read_text(&self, p: impl Into<PathInput>, im: Option<String>) -> FsResult<String> {
    self.file(p)?.text(im).await
  }
  pub async fn write_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> {
    self.file(p)?.write(d, o).await
  }
  pub async fn append_file(&self, p: impl Into<PathInput>, d: impl Into<WriteSource>, o: WriteOptions) -> FsResult<WriteResult> {
    self.file(p)?.append(d, o).await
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
  pub async fn mkdir(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
    self.run_op(p, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true, |p, c, ctx| p.mkdir(c, opts.recursive, ctx)).await
  }
  pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
    let prefix_url = self.resolve(prefix)?;
    ensure(is_hierarchical(&prefix_url), || inv_path(&prefix_url, format!("non-hierarchical {prefix_url}")))?;
    let (parent, leaf) = if prefix_url.path().ends_with('/') {
      (prefix_url.clone(), String::new())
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
  pub async fn remove(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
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
        let _ = self.remove(to, RemoveOptions { recursive: false, force: true }).await;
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
  pub async fn copy(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<u64> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    self.check_policy(&from, FsPermissionSet::READ, "copy")?;
    self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
    let (sm, dm) = (self.route(&from)?, self.route(&to)?);
    if sm.id == dm.id && sm.provider.supported_ops().copy {
      let (cf, ct, ctx) = self.prep_pair((&sm, &from, FsPermissionSet::READ), (&dm, &to, FsPermissionSet::WRITE), "copy", true).await?;
      return sm.provider.copy(cf, ct, &ctx).await.map_err(|e| self.redact_policy_pair_err(e, (&from, FsPermissionSet::READ), (&to, FsPermissionSet::WRITE), "copy"));
    }
    self.copy_stream(&from, &to, &sm, &dm).await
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
  fn copy_tree<'a>(&'a self, from: Url, to: Url, sm: Mount, dm: Mount) -> BoxFuture<'a, FsResult<()>> {
    Box::pin(async move {
      let entry_type = if sm.provider.supported_ops().stat { self.stat(&from, StatOptions { follow: false }).await?.entry_type } else { EntryType::File };
      match entry_type {
        EntryType::Directory => {
          self.mkdir(&to, MkdirOptions { recursive: false }).await?;
          let (mut src_dir, mut dst_dir) = (from.clone(), to.clone());
          ensure_trailing_slash(&mut src_dir);
          ensure_trailing_slash(&mut dst_dir);
          let mut entries = self.readdir_stream(&src_dir).await?;
          while let Some(ent) = entries.next().await.transpose()? {
            self.copy_tree(resolve_path([ent.name.as_str()], Some(&src_dir))?, resolve_path([ent.name.as_str()], Some(&dst_dir))?, sm.clone(), dm.clone()).await?;
          }
          Ok(())
        }
        EntryType::Symlink if sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink => self.symlink(self.read_link(&from).await?, &to).await,
        _ => self.copy_stream(&from, &to, &sm, &dm).await.map(|_| ()),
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
      let is_dir = sm.provider.supported_ops().stat && self.stat(&from, StatOptions { follow: false }).await?.entry_type == EntryType::Directory;
      let cleanup_target = self.target_is_absent(&dm, &to, "rename").await;
      let res = async {
        self.copy_tree(from.clone(), to.clone(), sm, dm).await?;
        self.remove(&from, RemoveOptions { recursive: is_dir, force: false }).await
      }
      .await;
      if res.is_err() && cleanup_target {
        let _ = self.remove(&to, RemoveOptions { recursive: is_dir, force: true }).await;
      }
      return res;
    }
    sm.require_op(|o| o.rename, "rename", &from)?;
    let (cf, ct, ctx) = self.prep_pair((&sm, &from, FsPermissionSet::WRITE), (&sm, &to, FsPermissionSet::WRITE), "rename", false).await?;
    sm.provider.rename(cf, ct, &ctx).await.map_err(|e| self.redact_policy_pair_err(e, (&from, FsPermissionSet::WRITE), (&to, FsPermissionSet::WRITE), "rename"))
  }
  pub async fn stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    self.run_op(u, FsPermissionSet::READ, |o| o.stat, "stat", fl, |p, c, ctx| p.stat(c, opts.follow, ctx)).await
  }
  pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
    match self.stat(p, StatOptions::default()).await {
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
  pub fn walk(&self, root: impl Into<PathInput>, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_stream(root.into(), None, false, opts)
  }
  pub fn glob(&self, root: impl Into<PathInput>, patterns: &[String], opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    if patterns.is_empty() {
      self.walk_stream(root.into(), None, true, opts)
    } else {
      match compile_glob(patterns) {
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
    let merged = self.policy.as_ref().map_or_else(|| intercept.clone(), |e| e.intercept().intersect(&intercept));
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
  pub async fn resolve_and_stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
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
    let mut routed = Vec::with_capacity(urls.len());
    for u in urls {
      assert_location(u)?;
      let root = conf_root(self.policy.as_deref(), u, u, FsPermissionSet::READ, "resolve_and_stat_batch")?;
      let m = self.route(u)?;
      m.require_op(|o| o.stat, "resolve_and_stat_batch", u)?;
      routed.push((m, root));
    }
    let check_item = |item: Option<FsResult<ResolveAndStatResult>>, u: &Url| match item {
      Some(Ok(r)) => self.check_policy(&r.url, FsPermissionSet::READ, "resolve_and_stat_batch").map(|()| r),
      Some(Err(err)) => Err(self.redact_policy_err(err, u, FsPermissionSet::READ, "resolve_and_stat_batch")),
      None => Err(fserr(FsErrorCode::Unknown, u, "provider returned short batch")),
    };
    let (mut out, mut start) = (Vec::with_capacity(urls.len()), 0);
    while start < urls.len() {
      let (ref m, ref root) = routed[start];
      let mut end = start + 1;
      while end < urls.len() && routed[end].0.id == m.id && routed[end].1 == *root {
        end += 1;
      }
      let slice = &urls[start..end];
      let (mut pre, mut dispatch) = (Vec::with_capacity(slice.len()), Vec::with_capacity(slice.len()));
      if self.policy.is_some() && m.provider.supported_ops().realpath && root.is_none() {
        for u in slice {
          pre.push(self.resolve_policy_url(m, u, FsPermissionSet::READ, "resolve_and_stat_batch", opts.follow || is_trailing_dir(u)).await.map(|c| dispatch.push(c)));
        }
      } else {
        dispatch.extend_from_slice(slice);
        pre.resize_with(slice.len(), || Ok(()));
      }
      let mut batch = if dispatch.is_empty() { Vec::new() } else { m.provider.resolve_and_stat_batch(&dispatch, opts, &op_ctx(root.clone())).await }.into_iter();
      out.extend(slice.iter().zip(pre).map(|(u, p)| p.and_then(|()| check_item(batch.next(), u))));
      start = end;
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
    let (url, policy) = (url.clone(), self.policy.clone());
    Ok(async move {
      let (p, req_url) = (mount.provider.as_ref(), url.clone());
      let (url, ctx) = resolve_target_with(policy.as_deref(), &mount, &url, FsPermissionSet::READ, "read", true).await?;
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
    let mut fwd = WriteOptions { atomic: opts.atomic && !staged, if_match: native.then(|| opts.if_match.clone()).flatten(), ..opts.clone() };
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
        return p.write(url.clone(), body.take(), fwd, &OpContext::confined(root)).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
      }
    }
    let canon = self.resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", !opts.exclusive).await?;
    let canon_ctx = op_ctx(conf_root(self.policy.as_deref(), &canon, url, FsPermissionSet::WRITE, "write")?);
    if !staged && !(opts.exclusive && ops.realpath) {
      if opts.if_match.is_some() && !native {
        check_ver(p, &mount.prefix, &canon, opts.if_match.as_deref(), true, &canon_ctx).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"))?;
        ensure(!is_dir_url(&canon), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
      }
      return p.write(canon, body.take(), fwd, &canon_ctx).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
    }
    let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
    let (dest, stats) = resolve_write_target(&canon, &mount.prefix, p, &owns, staged, opts.exclusive, &canon_ctx).await.map_err(|err| {
      if err.code == FsErrorCode::NotFound
        && let Some(ref exp) = opts.if_match
      {
        match_version(url, None, exp, &mount.prefix).unwrap_err()
      } else {
        self.redact_policy_err(err, url, FsPermissionSet::WRITE, "write")
      }
    })?;
    let dest_root = conf_root(self.policy.as_deref(), &dest, url, FsPermissionSet::WRITE, "write")?;
    if let Some(ref exp) = opts.if_match {
      match_version(&dest, stats.as_ref(), exp, &mount.prefix)?;
    }
    ensure(!is_dir_url(&dest) && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Directory), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
    ensure(!(opts.exclusive && stats.is_some()), || fserr(FsErrorCode::AlreadyExists, &dest, "file exists"))?;
    let dest_ctx = op_ctx(dest_root.clone());
    if !staged {
      return p.write(dest, body.take(), fwd, &dest_ctx).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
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
    let (temp, rename_ctx) = (temp.unwrap(), OpContext::confined_pair(temp_root.clone(), dest_root));
    let commit: FsResult<WriteResult> = async {
      for r in 0..=ATOMIC_RENAME_RETRIES {
        check_ver(p, &mount.prefix, &dest, opts.if_match.as_deref(), false, &dest_ctx).await?;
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
  pub fn watch(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    self.start_watcher(&mount, url, opts)
  }
  pub async fn watch_async(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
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
    BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsProvider, FsResult, OpContext,
    RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, TransferOptions, WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteResult, bytes_stream, clamp_range, ensure,
    ensure_trailing_slash, fserr, now_millis, percent_decode_segment, resolve_path,
  };
  use cordis_core::lock::{read, write};
  use futures_util::{StreamExt, stream};
  use serde::{Deserialize, Serialize};
  use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    ops::Bound,
    sync::{
      Arc, RwLock, Weak,
      atomic::{AtomicUsize, Ordering},
    },
  };
  use url::Url;

  const MAX_LINKS: usize = 40;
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
  fn ev_url_for(loc: &Loc, segs: &[String]) -> Url {
    if segs == loc.segs.as_slice() { loc.url.clone() } else { segs_to_url(&loc.root, segs, false).unwrap_or_else(|_| loc.url.clone()) }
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
  fn emit(notes: Notes) {
    notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
  }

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
    fn symlink(t: String, mtime: i64) -> Self {
      Self { kind: NodeKind::Symlink(t), mtime, mode: 0o777, version: String::new() }
    }
    fn is_dir(&self) -> bool {
      matches!(self.kind, NodeKind::Dir)
    }
    fn is_file(&self) -> bool {
      matches!(self.kind, NodeKind::File(_))
    }
    fn bytes(&self) -> usize {
      match &self.kind {
        NodeKind::Dir => 0,
        NodeKind::File(d) => d.len(),
        NodeKind::Symlink(t) => t.len(),
      }
    }
    fn file_bytes(&self) -> Option<&[u8]> {
      if let NodeKind::File(d) = &self.kind { Some(d) } else { None }
    }
    fn link_target(&self) -> Option<&str> {
      if let NodeKind::Symlink(t) = &self.kind { Some(t) } else { None }
    }
    fn entry_type(&self) -> EntryType {
      match &self.kind {
        NodeKind::Dir => EntryType::Directory,
        NodeKind::File(_) => EntryType::File,
        NodeKind::Symlink(_) => EntryType::Symlink,
      }
    }
    fn stats(&self) -> Stats {
      let size = self.file_bytes().map_or(0, |d| d.len() as u64);
      Stats { entry_type: self.entry_type(), size, mtime_ms: self.mtime, mode: Some(self.mode), version: self.is_file().then(|| self.version.clone()), dev: None, ino: None }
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

  #[derive(Default)]
  struct State {
    roots: HashMap<String, BTreeMap<Vec<String>, Node>>,
    total_bytes: usize,
    total_entries: usize,
    next_ver: u64,
    next_sub: u64,
    subs: HashMap<String, HashMap<Vec<String>, Vec<Sub>>>,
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
    fn resolve_segs(&self, loc: &Loc, (follow_leaf, allow_missing, deep_missing): (bool, bool, bool), q: Quotas) -> FsResult<Vec<String>> {
      let (root, segs, url) = (loc.root.as_str(), loc.segs.as_slice(), &loc.url);
      if segs.is_empty() {
        return Ok(Vec::new());
      }
      let Some(tree) = self.roots.get(root) else {
        return if deep_missing || (allow_missing && segs.len() == 1) { Ok(segs.to_vec()) } else { Err(nf(url)) };
      };
      let push_seg = |cur: &mut Vec<String>, s: String| -> FsResult<()> {
        if s == ".." {
          cur.pop();
          return Ok(());
        }
        ensure(s.len() <= q.max_seg, || inv(url, "segment too long"))?;
        cur.push(s);
        ensure(cur.len() <= q.max_depth, || inv(url, "path too deep"))
      };
      let (mut queue, mut cur, mut links) = (segs.iter().cloned().collect::<VecDeque<_>>(), Vec::new(), 0usize);
      while let Some(seg) = queue.pop_front() {
        let is_parent = seg == "..";
        push_seg(&mut cur, seg)?;
        if is_parent {
          continue;
        }
        match tree.get(&cur) {
          Some(n) if n.link_target().is_some() && (!queue.is_empty() || follow_leaf) => {
            ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
            links += 1;
            let target = n.link_target().unwrap();
            cur.pop();
            if target.starts_with('/') {
              cur.clear();
            }
            target.split('/').filter(|s| !s.is_empty() && *s != ".").rev().for_each(|p| queue.push_front(p.to_owned()));
          }
          Some(n) if !queue.is_empty() && !n.is_dir() => return Err(not_dir(url)),
          Some(_) => {}
          None if queue.is_empty() && allow_missing => return Ok(cur),
          None if deep_missing => return queue.into_iter().try_for_each(|rem| push_seg(&mut cur, rem)).map(|()| cur),
          None => return Err(nf(url)),
        }
      }
      Ok(cur)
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
  struct BudgetGuard(Arc<AtomicUsize>, usize);
  impl BudgetGuard {
    fn reserve(b: &Arc<AtomicUsize>, amount: usize, max_total: usize, url: &Url) -> FsResult<Self> {
      b.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(amount).filter(|&n| n <= max_total)).map_err(|_| quota_err(url, "max_total_bytes"))?;
      Ok(Self(Arc::clone(b), amount))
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
  fn locate(url: &Url, q: Quotas) -> FsResult<Loc> {
    let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
    let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
    for raw in path.split('/').filter(|s| !s.is_empty()) {
      let dec = percent_decode_segment(raw, url)?;
      ensure(dec.len() <= q.max_seg, || inv(url, "segment too long"))?;
      segs.push(dec);
    }
    ensure(segs.len() <= q.max_depth, || inv(url, "path too deep"))?;
    Ok(Loc { root, segs, trail, url: url.clone() })
  }
  fn check_quotas(st: &State, q: Quotas, bd: isize, ed: isize, flen: Option<usize>, url: &Url) -> FsResult<()> {
    ensure(!flen.is_some_and(|n| n > q.max_file), || quota_err(url, "max_file_bytes"))?;
    ensure(!(bd > 0 && st.total_bytes.saturating_add(bd as usize) > q.max_total), || quota_err(url, "max_total_bytes"))?;
    ensure(!(ed > 0 && st.total_entries.saturating_add(ed as usize) > q.max_entries), || quota_err(url, "max_entries"))
  }

  fn apply_delta(st: &mut State, budget: &AtomicUsize, bd: isize, ed: isize) {
    (st.total_bytes, st.total_entries) = (st.total_bytes.saturating_add_signed(bd), st.total_entries.saturating_add_signed(ed));
    let _ = if bd >= 0 { budget.fetch_add(bd as usize, Ordering::AcqRel) } else { budget.fetch_sub((-bd) as usize, Ordering::AcqRel) };
  }
  fn touch_parent(tree: &mut BTreeMap<Vec<String>, Node>, segs: &[String], now: i64) {
    if let Some(p) = segs.split_last().and_then(|(_, par)| tree.get_mut(par)) {
      p.mtime = now;
    }
  }

  fn notify_subtree(st: &mut State, root: &str, items: impl IntoIterator<Item = (Vec<String>, bool)>, root_segs: &[String], root_url: &Url, fk: WatchEventKind, dk: WatchEventKind) -> Notes {
    if !st.subs.contains_key(root) {
      return Vec::new();
    }
    let (root_u, mut n) = (Url::parse(root).unwrap(), Vec::new());
    for (segs, is_dir) in items {
      if let Ok(u) = if segs == root_segs { Ok(root_url.clone()) } else { resolve_path(segs.clone(), Some(&root_u)) } {
        n.extend(notify(st, root, &segs, &u, if is_dir { dk } else { fk }));
      }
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
        Url::parse("memory:///").unwrap()
      } else if let Some(sc) = mount_prefix.strip_suffix(':') {
        Url::parse(&format!("{sc}:///")).map_err(|e| FsError::invalid_path(None, e.to_string()))?
      } else {
        let mut u = Url::parse(mount_prefix).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
        crate::assert_location(&u)?;
        ensure_trailing_slash(&mut u);
        u
      };
      type StageAcc = (HashMap<(String, Vec<String>), Option<usize>>, Vec<(Loc, Option<Vec<u8>>)>, isize, isize);
      fn visit(q: Quotas, st: &State, acc: &mut StageAcc, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
        for (k, v) in tree {
          let url = if crate::is_url(k) {
            let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
            crate::assert_location(&u)?;
            u
          } else {
            resolve_path(k.as_str(), Some(base))?
          };
          let (loc, is_file) = (locate(&url, q)?, matches!(v, MemoryTree::File(_)));
          let lookup = |pend: &HashMap<(String, Vec<String>), Option<usize>>, r: &str, s: &[String]| {
            pend.get(&(r.to_owned(), s.to_vec())).copied().or_else(|| st.get(r, s).map(|n| (!n.is_dir()).then_some(n.bytes()))).or_else(|| s.is_empty().then_some(None))
          };
          for i in 1..loc.segs.len() + usize::from(!is_file) {
            match lookup(&acc.0, &loc.root, &loc.segs[..i]) {
              Some(None) => {}
              Some(Some(_)) => return Err(not_dir(&url)),
              None => {
                acc.0.insert((loc.root.clone(), loc.segs[..i].to_vec()), None);
                acc.3 += 1;
              }
            }
          }
          match v {
            MemoryTree::File(data) => {
              check_file_loc(&loc, false)?;
              ensure(data.len() <= q.max_file, || quota_err(&url, "max_file_bytes"))?;
              match lookup(&acc.0, &loc.root, &loc.segs) {
                Some(None) => return Err(is_dir(&url)),
                Some(Some(prev)) => acc.2 += data.len() as isize - prev as isize,
                None => (acc.2, acc.3) = (acc.2 + data.len() as isize, acc.3 + 1),
              }
              acc.0.insert((loc.root.clone(), loc.segs.clone()), Some(data.len()));
              acc.1.push((loc, Some(data.clone())));
            }
            MemoryTree::Dir(children) => {
              acc.1.push((loc, None));
              let mut sub = url.clone();
              ensure_trailing_slash(&mut sub);
              visit(q, st, acc, children, &sub)?;
            }
          }
        }
        Ok(())
      }
      let (now, mut st, mut acc) = (now_millis(), write(&self.state), StageAcc::default());
      visit(self.quotas, &st, &mut acc, tree, &base)?;
      let (_, ops, bd, ed) = acc;
      check_quotas(&st, self.quotas, bd, ed, None, ops.first().map_or(&base, |(l, _)| &l.url))?;
      for (loc, data) in ops {
        let ver = data.is_some().then(|| st.next_version());
        let t = st.root_mut(&loc.root, now);
        (1..loc.segs.len()).for_each(|i| _ = t.entry(loc.segs[..i].to_vec()).or_insert_with(|| Node::dir(now)));
        match data {
          Some(bytes) => _ = t.insert(loc.segs, Node::file(bytes, now, 0o644, ver.unwrap())),
          None => _ = t.entry(loc.segs).or_insert_with(|| Node::dir(now)),
        }
      }
      apply_delta(&mut st, &self.budget, bd, ed);
      Ok(())
    }
    fn with_write<T>(&self, f: impl FnOnce(&mut State) -> FsResult<(T, Notes)>) -> FsResult<T> {
      let (val, notes) = f(&mut write(&self.state))?;
      emit(notes);
      Ok(val)
    }
    fn mutate_meta(&self, url: Url, use_ev_url: bool, f: impl FnOnce(&mut Node)) -> FsResult<()> {
      let loc = locate(&url, self.quotas)?;
      self.with_write(|st| {
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
        let node = st.roots.get_mut(&loc.root).and_then(|t| t.get_mut(&segs)).ok_or_else(|| nf(&url))?;
        let is_d = node.is_dir();
        ensure(!(loc.trail && !is_d), || not_dir(&url))?;
        f(node);
        if node.is_file() {
          st.next_ver += 1;
          node.version = format!("v{}", st.next_ver);
        }
        let notes = if is_d { Vec::new() } else { notify(st, &loc.root, &segs, &if use_ev_url { ev_url_for(&loc, &segs) } else { url }, WatchEventKind::Modify) };
        Ok(((), notes))
      })
    }

    fn commit_file(&self, st: &mut State, root: &str, segs: &[String], data: Vec<u8>, (mode, append, prev): (u32, bool, Option<usize>), (u, ev_u): (&Url, &Url)) -> FsResult<(String, Notes)> {
      let (now, created, pb) = (now_millis(), prev.is_none(), prev.unwrap_or(0));
      let new_len = if append && !created { pb.saturating_add(data.len()) } else { data.len() };
      let (bd, ed) = (new_len as isize - pb as isize, isize::from(created));
      check_quotas(st, self.quotas, bd, ed, Some(new_len), u)?;
      let ver = st.next_version();
      let tree = st.root_mut(root, now);
      if created {
        touch_parent(tree, segs, now);
      }
      if append && !created {
        let node = tree.get_mut(segs).unwrap();
        if let NodeKind::File(ref mut buf) = node.kind {
          buf.extend_from_slice(&data);
        } else {
          node.kind = NodeKind::File(data);
        }
        (node.mtime, node.mode, node.version) = (now, mode, ver.clone());
      } else {
        tree.insert(segs.to_vec(), Node::file(data, now, mode, ver.clone()));
      }
      apply_delta(st, &self.budget, bd, ed);
      Ok((ver, notify(st, root, segs, ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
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
      Some(locate(url, self.quotas).and_then(|loc| read(&self.state).resolve_segs(&loc, DEEP, self.quotas).and_then(|s| segs_to_url(&loc.root, &s, loc.trail))))
    }
    fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      ready_fut((|| {
        let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
        let segs = st.resolve_segs(&loc, FOLLOW_MISS, self.quotas)?;
        ensure(!(loc.trail && !segs.is_empty() && st.get(&loc.root, &segs).is_some_and(|n| !n.is_dir())), || not_dir(&url))?;
        Ok(RealpathResult { url: segs_to_url(&loc.root, &segs, loc.trail)? })
      })())
    }
    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
      let (loc, filter) = (locate(watcher.url(), self.quotas)?, watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?);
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
        if st.subs.get_mut(&root).is_some_and(|by_p| {
          if by_p.get_mut(&prefix).is_some_and(|v| {
            v.retain(|s| s.id != id);
            v.is_empty()
          }) {
            by_p.remove(&prefix);
          }
          by_p.is_empty()
        }) {
          st.subs.remove(&root);
        }
      }))
    }
    fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      ready_fut((|| {
        let (loc, has_im) = (locate(&url, self.quotas)?, opts.if_match.is_some());
        check_file_loc(&loc, has_im)?;
        let st = read(&self.state);
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound && has_im { ver_err(&url) } else { e })?;
        let node = st.get(&loc.root, &segs).ok_or_else(|| if has_im { ver_err(&url) } else { nf(&url) })?;
        ensure(node.is_file(), || if has_im { ver_err(&url) } else { is_dir(&url) })?;
        ensure(opts.if_match.as_ref().is_none_or(|exp| node.version == *exp), || ver_err(&url))?;
        let data = node.file_bytes().unwrap_or(&[]);
        let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
        Ok(ReadResult { stream: bytes_stream(data[from as usize..to as usize].to_vec()), version: Some(node.version.clone()) })
      })())
    }
    fn write(&self, url: Url, mut body: ByteStream, opts: TransferOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      Box::pin(async move {
        let (loc, has_im) = (locate(&url, self.quotas)?, opts.if_match.is_some());
        check_file_loc(&loc, has_im)?;
        let wmode = if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS };
        let mut credit = if opts.append {
          0
        } else {
          let st = read(&self.state);
          st.resolve_segs(&loc, wmode, self.quotas).ok().and_then(|s| st.get(&loc.root, &s).filter(|n| n.is_file()).map(Node::bytes)).unwrap_or(0)
        };
        let (mut incoming, mut guards) = (Vec::new(), Vec::new());
        while let Some(c) = body.next().await.transpose()? {
          if c.is_empty() {
            continue;
          }
          ensure(incoming.len().saturating_add(c.len()) <= self.quotas.max_file, || quota_err(&url, "max_file_bytes"))?;
          let need = c.len().saturating_sub(credit);
          credit = credit.saturating_sub(c.len());
          if need > 0 {
            guards.push(BudgetGuard::reserve(&self.budget, need, self.quotas.max_total, &url)?);
          }
          incoming.extend_from_slice(&c);
        }
        self.with_write(|st| {
          st.root_mut(&loc.root, now_millis());
          let segs = st.resolve_segs(&loc, wmode, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound && has_im { ver_err(&url) } else { e })?;
          ensure(!segs.is_empty(), || if has_im { ver_err(&url) } else { is_dir(&url) })?;
          let (prev_bytes, prev_mode) = {
            let prev = st.get(&loc.root, &segs);
            ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev, Some(n) if n.is_file() && n.version == *exp)), || ver_err(&url))?;
            ensure(!(opts.exclusive && prev.is_some()), || exists(&url))?;
            ensure(!prev.is_some_and(Node::is_dir), || is_dir(&url))?;
            (prev.map(Node::bytes), prev.map(|p| p.mode))
          };
          guards.iter_mut().for_each(BudgetGuard::release);
          let (mode, ev_url) = (opts.mode.or(prev_mode).unwrap_or(0o644) & 0o7777, ev_url_for(&loc, &segs));
          let (ver, notes) = self.commit_file(st, &loc.root, &segs, incoming, (mode, opts.append, prev_bytes), (&url, &ev_url))?;
          Ok((WriteResult { version: Some(ver) }, notes))
        })
      })
    }
    fn copy(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
      ready_fut((|| {
        let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
        check_file_loc(&sl, false)?;
        check_file_loc(&dl, false)?;
        self.with_write(|st| {
          let s_segs = st.resolve_segs(&sl, FOLLOW, self.quotas)?;
          let sn = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&src))?;
          let (data, mode) = (sn.file_bytes().ok_or_else(|| is_dir(&src))?.to_vec(), sn.mode);
          st.root_mut(&dl.root, now_millis());
          let d_segs = st.resolve_segs(&dl, FOLLOW_MISS, self.quotas)?;
          ensure(!d_segs.is_empty(), || is_dir(&dest))?;
          let prev = st.get(&dl.root, &d_segs);
          ensure(!prev.is_some_and(Node::is_dir), || is_dir(&dest))?;
          let (prev_bytes, len) = (prev.map(Node::bytes), data.len() as u64);
          Ok((len, self.commit_file(st, &dl.root, &d_segs, data, (mode, false, prev_bytes), (&dest, &dest))?.1))
        })
      })())
    }
    fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut((|| {
        let loc = locate(&link, self.quotas)?;
        check_file_loc(&loc, false)?;
        ensure(!target.is_empty(), || inv(&link, "empty symlink target"))?;
        self.with_write(|st| {
          let now = now_millis();
          st.root_mut(&loc.root, now);
          let segs = st.resolve_segs(&loc, NO_FOLLOW_MISS, self.quotas)?;
          ensure(!segs.is_empty(), || is_dir(&link))?;
          ensure(st.get(&loc.root, &segs).is_none(), || exists(&link))?;
          let bd = target.len() as isize;
          check_quotas(st, self.quotas, bd, 1, Some(target.len()), &link)?;
          let tree = st.root_mut(&loc.root, now);
          touch_parent(tree, &segs, now);
          tree.insert(segs.clone(), Node::symlink(target, now));
          apply_delta(st, &self.budget, bd, 1);
          Ok(((), notify(st, &loc.root, &segs, &link, WatchEventKind::Create)))
        })
      })())
    }
    fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      ready_fut((|| {
        let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
        ensure(!loc.trail, || not_dir(&url))?;
        let segs = st.resolve_segs(&loc, NO_FOLLOW, self.quotas)?;
        st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.link_target().map(str::to_owned).ok_or_else(|| inv(&url, "not a symlink"))
      })())
    }
    fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, false, |n| n.mode = mode & 0o7777))
    }
    fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut((|| {
        let loc = locate(&url, self.quotas)?;
        check_file_loc(&loc, false)?;
        let new_len = usize::try_from(len).ok().filter(|&n| n <= self.quotas.max_file && isize::try_from(n).is_ok()).ok_or_else(|| quota_err(&url, "max_file_bytes"))?;
        self.with_write(|st| {
          let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
          ensure(!segs.is_empty(), || is_dir(&url))?;
          let prev_len = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.file_bytes().ok_or_else(|| is_dir(&url))?.len();
          let bd = new_len as isize - prev_len as isize;
          check_quotas(st, self.quotas, bd, 0, Some(new_len), &url)?;
          let (now, ver) = (now_millis(), st.next_version());
          let node = st.roots.get_mut(&loc.root).unwrap().get_mut(&segs).unwrap();
          if let NodeKind::File(ref mut buf) = node.kind {
            buf.resize(new_len, 0);
          }
          (node.mtime, node.version) = (now, ver);
          apply_delta(st, &self.budget, bd, 0);
          let ev_url = ev_url_for(&loc, &segs);
          Ok(((), notify(st, &loc.root, &segs, &ev_url, WatchEventKind::Modify)))
        })
      })())
    }
    fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut(self.mutate_meta(url, true, |n| times.modified_ms.into_iter().for_each(|m| n.mtime = m)))
    }
    fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut((|| {
        let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
        ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &src, "cross-root rename"))?;
        ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &src, "cannot rename root"))?;
        self.with_write(|st| {
          let now = now_millis();
          let (s_segs, d_segs) = (st.resolve_segs(&sl, NO_FOLLOW, self.quotas)?, st.resolve_segs(&dl, NO_FOLLOW_MISS, self.quotas)?);
          ensure(!s_segs.is_empty() && !d_segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &src, "cannot rename root"))?;
          let src_dir = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&src))?.is_dir();
          ensure(!((sl.trail || dl.trail) && !src_dir), || not_dir(if sl.trail { &src } else { &dest }))?;
          if s_segs == d_segs {
            return Ok(((), Vec::new()));
          }
          ensure(!d_segs.starts_with(&s_segs), || inv(&dest, "cannot rename into self"))?;
          let has_dst = st.roots.get(&dl.root).and_then(|t| t.get(&d_segs).map(|dn| (t, dn))).map_or(Ok(false), |(tree, dn)| -> FsResult<bool> {
            ensure(dn.is_dir() == src_dir, || if dn.is_dir() { is_dir(&dest) } else { not_dir(&dest) })?;
            ensure(!(dn.is_dir() && has_children(tree, &d_segs)), || fserr(FsErrorCode::DirectoryNotEmpty, &dest, "dir not empty"))?;
            Ok(true)
          })?;
          let (mut bd, mut ed, mut moved, tree) = (0isize, 0isize, Vec::new(), st.roots.get_mut(&sl.root).unwrap());
          let keys = if src_dir { subtree_keys(tree, &s_segs) } else { vec![s_segs.clone()] };
          ensure(!keys.iter().any(|k| d_segs.len() + k.len() - s_segs.len() > self.quotas.max_depth), || inv(&dest, "depth exceeds max_path_depth"))?;
          if has_dst && let Some(old) = tree.remove(&d_segs) {
            (bd, ed) = (-(old.bytes() as isize), -1);
          }
          for k in keys {
            if let Some(node) = tree.remove(&k) {
              let nk = [d_segs.as_slice(), &k[s_segs.len()..]].concat();
              if src_dir {
                moved.push((k, nk.clone(), node.is_dir()));
              }
              tree.insert(nk, node);
            }
          }
          touch_parent(tree, &s_segs, now);
          touch_parent(tree, &d_segs, now);
          apply_delta(st, &self.budget, bd, ed);
          let mut notes = if src_dir {
            notify_subtree(st, &sl.root, moved.iter().map(|(o, _, d)| (o.clone(), *d)), &s_segs, &src, WatchEventKind::Remove, WatchEventKind::RemoveDir)
          } else {
            notify(st, &sl.root, &s_segs, &src, WatchEventKind::Remove)
          };
          notes.extend(if src_dir {
            notify_subtree(st, &dl.root, moved.into_iter().map(|(_, n, d)| (n, d)), &d_segs, &dest, WatchEventKind::Create, WatchEventKind::CreateDir)
          } else {
            notify(st, &dl.root, &d_segs, &dest, if has_dst { WatchEventKind::Modify } else { WatchEventKind::Create })
          });
          Ok(((), notes))
        })
      })())
    }
    fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut((|| {
        let loc = locate(&url, self.quotas)?;
        ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &url, "cannot remove root"))?;
        self.with_write(|st| {
          let now = now_millis();
          let segs = st.resolve_segs(&loc, NO_FOLLOW, self.quotas)?;
          ensure(!segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &url, "cannot remove root"))?;
          let dir = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.is_dir();
          ensure(!(loc.trail && !dir), || not_dir(&url))?;
          let (mut bd, mut ed, mut removed, tree) = (0isize, 0isize, Vec::new(), st.roots.get_mut(&loc.root).unwrap());
          ensure(!(dir && !recursive && has_children(tree, &segs)), || fserr(FsErrorCode::DirectoryNotEmpty, &url, "dir not empty"))?;
          for k in if dir && recursive { subtree_keys(tree, &segs) } else { vec![segs.clone()] } {
            if let Some(old) = tree.remove(&k) {
              (bd, ed) = (bd - old.bytes() as isize, ed - 1);
              if dir && recursive {
                removed.push((k, old.is_dir()));
              }
            }
          }
          touch_parent(tree, &segs, now);
          apply_delta(st, &self.budget, bd, ed);
          let notes = if dir && recursive {
            notify_subtree(st, &loc.root, removed.into_iter().rev(), &segs, &url, WatchEventKind::Remove, WatchEventKind::RemoveDir)
          } else {
            notify(st, &loc.root, &segs, &url, if dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })
          };
          Ok(((), notes))
        })
      })())
    }
    fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      ready_fut((|| {
        let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
        if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
          return Ok(Node::dir(now_millis()).stats());
        }
        let segs = st.resolve_segs(&loc, if follow || loc.trail { FOLLOW } else { NO_FOLLOW }, self.quotas)?;
        let node = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?;
        ensure(!(loc.trail && !node.is_dir()), || not_dir(&url))?;
        Ok(node.stats())
      })())
    }
    fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      ready_fut((|| {
        let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
        if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
          return Ok(Box::pin(stream::empty()) as DirEntryStream);
        }
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
        ensure(st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.is_dir(), || not_dir(&url))?;
        let (tree, depth, mut entries, mut next_bound) = (st.roots.get(&loc.root).unwrap(), segs.len(), Vec::new(), None::<Vec<String>>);
        'scan: loop {
          let start = next_bound.as_deref().map_or(Bound::Excluded(segs.as_slice()), Bound::Included);
          for (k, n) in tree.range::<[String], _>((start, Bound::Unbounded)) {
            if !k.starts_with(&segs) {
              break 'scan;
            }
            let is_child = k.len() == depth + 1;
            if is_child {
              entries.push(Ok(DirEntry { name: k[depth].clone(), entry_type: n.entry_type() }));
            }
            if !is_child || n.is_dir() {
              next_bound = Some([segs.as_slice(), &[format!("{}\0", k[depth])]].concat());
              continue 'scan;
            }
          }
          break;
        }
        Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
      })())
    }
    fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      ready_fut((|| {
        let (loc, now) = (locate(&url, self.quotas)?, now_millis());
        self.with_write(|st| {
          st.root_mut(&loc.root, now);
          if loc.segs.is_empty() {
            return if recursive { Ok(((), Vec::new())) } else { Err(exists(&url)) };
          }
          let (segs, to_add) = if !recursive {
            let segs = st.resolve_segs(&loc, NO_FOLLOW_MISS, self.quotas)?;
            ensure(st.get(&loc.root, &segs).is_none(), || exists(&url))?;
            (segs.clone(), vec![segs])
          } else {
            let (mut cur, mut to_add) = (Vec::new(), Vec::new());
            for (idx, seg) in loc.segs.iter().enumerate() {
              let is_last = idx + 1 == loc.segs.len();
              cur.push(seg.clone());
              ensure(cur.len() <= self.quotas.max_depth, || inv(&url, "path too deep"))?;
              if !to_add.is_empty() {
                to_add.push(cur.clone());
                continue;
              }
              match st.get(&loc.root, &cur) {
                Some(n) if n.link_target().is_some() => {
                  let res = st
                    .resolve_segs(&Loc { root: loc.root.clone(), segs: cur, trail: false, url: url.clone() }, FOLLOW, self.quotas)
                    .map_err(|e| if e.code == FsErrorCode::NotFound { exists(&url) } else { e })?;
                  match st.get(&loc.root, &res) {
                    Some(t) if t.is_dir() && is_last => return Ok(((), Vec::new())),
                    Some(t) if t.is_dir() => cur = res,
                    Some(_) => return Err(if is_last { exists(&url) } else { not_dir(&url) }),
                    None => return Err(exists(&url)),
                  }
                }
                Some(n) if is_last => return if n.is_dir() { Ok(((), Vec::new())) } else { Err(exists(&url)) },
                Some(n) if n.is_dir() => {}
                Some(_) => return Err(not_dir(&url)),
                None => to_add.push(cur.clone()),
              }
            }
            (cur, to_add)
          };
          let ed = to_add.len() as isize;
          check_quotas(st, self.quotas, 0, ed, None, &url)?;
          let tree = st.root_mut(&loc.root, now);
          if let Some(first) = to_add.first() {
            touch_parent(tree, first, now);
          }
          to_add.into_iter().for_each(|p| _ = tree.insert(p, Node::dir(now)));
          apply_delta(st, &self.budget, 0, ed);
          Ok(((), notify(st, &loc.root, &segs, &url, WatchEventKind::CreateDir)))
        })
      })())
    }
  }
}
