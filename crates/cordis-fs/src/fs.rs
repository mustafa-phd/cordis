//! Virtual filesystem core types, glob/filter engine, mount table, and staged write pipeline.

use cordis_core::{
  Scoped, Service,
  lock::{lock, read, write},
  sleep_ms,
};
use futures_util::{
  Stream, StreamExt,
  stream::{self, BoxStream},
};
use std::{
  collections::{BTreeMap, HashMap, HashSet, VecDeque},
  future::Future,
  ops::Bound,
  path::PathBuf,
  pin::Pin,
  sync::{
    Arc, Mutex, RwLock, Weak,
    atomic::{AtomicU64, Ordering},
  },
  task::{Context, Poll},
};
use url::Url;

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
  pub(crate) fn fserr(code: FsErrorCode, url: &Url, msg: impl Into<String>) -> FsError {
    FsError::new(code, Some(url.clone()), msg)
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
    #[cfg(not(target_arch = "wasm32"))]
    {
      match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      0
    }
  }
}

pub mod version {
  use super::{
    entry::{EntryType, Stats},
    error::{FsErrorCode, FsResult, fserr},
  };
  use url::Url;
  pub fn match_version(url: &Url, stats: Option<&Stats>, if_match: &str, prefix: &str) -> FsResult<()> {
    let Some(s) = stats else {
      return Err(fserr(FsErrorCode::VersionMismatch, url, format!("missing {url}")));
    };
    if s.entry_type != EntryType::File {
      return Err(fserr(FsErrorCode::VersionMismatch, url, format!("{url} is {:?}", s.entry_type)));
    }
    match s.version.as_deref() {
      None => Err(fserr(FsErrorCode::Unknown, url, format!("{prefix} reports no version for {url}"))),
      Some(v) if v != if_match => Err(fserr(FsErrorCode::VersionMismatch, url, format!("{v:?} != {if_match:?}"))),
      Some(_) => Ok(()),
    }
  }
}

pub mod path {
  use super::error::{FsError, FsResult};
  use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
  use url::Url;
  const NAME_ENCODE_SET: &AsciiSet = &CONTROLS.remove(0x7F).add(b' ').add(b'%').add(b'?').add(b'#').add(b'\\');
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum PathInput {
    Url(Url),
    Path(String),
    Segments(Vec<String>),
  }
  impl From<Url> for PathInput {
    fn from(u: Url) -> Self {
      Self::Url(u)
    }
  }
  impl From<&Url> for PathInput {
    fn from(u: &Url) -> Self {
      Self::Url(u.clone())
    }
  }
  impl From<String> for PathInput {
    fn from(p: String) -> Self {
      Self::Path(p)
    }
  }
  impl From<&str> for PathInput {
    fn from(p: &str) -> Self {
      Self::Path(p.to_owned())
    }
  }
  impl From<Vec<String>> for PathInput {
    fn from(s: Vec<String>) -> Self {
      Self::Segments(s)
    }
  }
  impl From<&[&str]> for PathInput {
    fn from(s: &[&str]) -> Self {
      Self::Segments(s.iter().map(|v| (*v).to_owned()).collect())
    }
  }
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
    decode_percent_strict(seg).ok_or_else(|| FsError::invalid_path(Some(url.clone()), format!("invalid percent-encoding in {url}")))
  }
  pub(crate) fn ensure_trailing_slash(url: &mut Url) {
    if !url.path().ends_with('/') {
      let p = format!("{}/", url.path());
      url.set_path(&p);
    }
  }
  fn is_root_path(url: &Url) -> bool {
    let (p, b) = (url.path(), url.path().as_bytes());
    p.is_empty() || p == "/" || (url.scheme() == "file" && b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' && (b.len() == 3 || (b.len() == 4 && b[3] == b'/')))
  }
  pub(super) fn is_trailing_dir(url: &Url) -> bool {
    is_hierarchical(url) && !is_root_path(url) && url.path().ends_with('/')
  }
  pub(super) fn split_parent_leaf(url: &Url) -> Option<(Url, String, bool)> {
    if !is_hierarchical(url) || is_root_path(url) {
      return None;
    }
    let (path, tr) = (url.path(), url.path().ends_with('/'));
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    let slash = trimmed.rfind('/')?;
    let leaf = &trimmed[slash + 1..];
    if leaf.is_empty() {
      return None;
    }
    let mut parent = url.clone();
    parent.set_path(&trimmed[..=slash]);
    Some((parent, leaf.to_owned(), tr))
  }
  pub(super) fn append_encoded_segments(base: &Url, segs: &[String], trailing: bool) -> Url {
    let (mut out, mut p) = (base.clone(), base.path().trim_end_matches('/').to_owned());
    for s in segs {
      p.push('/');
      p.push_str(s);
    }
    if (trailing && !p.ends_with('/')) || p.is_empty() {
      p.push('/');
    }
    out.set_path(&p);
    out
  }
  pub(super) fn normalize_prefix(prefix: &str, check_hier: bool, kind: &str) -> FsResult<String> {
    if prefix.is_empty() {
      return Ok(String::new());
    }
    if is_scheme_only(prefix) {
      return Ok(prefix.to_ascii_lowercase());
    }
    let url = Url::parse(prefix).map_err(|e| FsError::invalid_path(None, format!("invalid {kind} prefix {prefix:?}")).with_cause(e))?;
    assert_location(&url)?;
    let h = url.as_str();
    Ok(if (!check_hier || is_hierarchical(&url)) && !h.ends_with('/') { format!("{h}/") } else { h.to_owned() })
  }
  pub(super) fn path_prefix_match(pre: &str, path: &str) -> bool {
    pre.is_empty() || path == pre || (path.len() > pre.len() && path.starts_with(pre) && path.as_bytes()[pre.len()] == b'/')
  }
  pub(crate) fn clamp_range(start: Option<i64>, end: Option<i64>, len: u64) -> (u64, u64) {
    let c = |v: i64| if v < 0 { len.saturating_sub(v.unsigned_abs()) } else { (v as u64).min(len) };
    let a = start.map_or(0, c);
    (a, end.map_or(len, c).max(a))
  }
  pub fn encode_name(name: &str) -> String {
    utf8_percent_encode(name, NAME_ENCODE_SET).to_string()
  }
  pub fn decode_percent_strict_result(input: &str) -> Result<String, &'static str> {
    let b = input.as_bytes();
    let Some(mut p) = b.iter().position(|&c| c == b'%') else {
      return Ok(input.to_owned());
    };
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    loop {
      out.extend_from_slice(&b[i..p]);
      let (Some(hi), Some(lo)) = (b.get(p + 1).copied().and_then(cordis_core::hex_nibble), b.get(p + 2).copied().and_then(cordis_core::hex_nibble)) else {
        return Err("malformed percent-encoding");
      };
      out.push((hi << 4) | lo);
      i = p + 3;
      match b[i..].iter().position(|&c| c == b'%') {
        Some(rel) => p = i + rel,
        None => {
          out.extend_from_slice(&b[i..]);
          break;
        }
      }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8")
  }
  pub fn decode_percent_strict(input: &str) -> Option<String> {
    decode_percent_strict_result(input).ok()
  }
  fn to_segments(names: &[&str], prefix: &str, base: &Url) -> Vec<String> {
    let mut segs: Vec<String> = Vec::new();
    for &n in names {
      if n.is_empty() || n == "." {
        continue;
      }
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
    let input = path.into();
    let bad = |m: &str| FsError::invalid_path(None, format!("{m}: {input:?}"));
    match &input {
      PathInput::Url(u) => Ok(u.clone()),
      PathInput::Path(s) if is_url(s) => Url::parse(s).map_err(|e| FsError::invalid_path(None, format!("invalid URL {s:?}")).with_cause(e)),
      _ => {
        let base = base.ok_or_else(|| bad("missing base URL"))?;
        if let PathInput::Segments(ns) = &input
          && ns.iter().any(|n| n.is_empty() || n == "." || n == ".." || n.contains('/'))
        {
          return Err(bad("invalid segment"));
        }
        if !is_hierarchical(base) {
          return Err(FsError::invalid_path(Some(base.clone()), format!("non-hierarchical {base}")));
        }
        let mut dir = base.clone();
        dir.set_query(None);
        dir.set_fragment(None);
        ensure_trailing_slash(&mut dir);
        let reference = match &input {
          PathInput::Path(s) => {
            let (mut p, b) = (s.as_str(), s.as_bytes());
            let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
            let pref: String = if b.len() >= 3 && matches!(b[0], b'/' | b'\\') && matches!(b[1], b'/' | b'\\') && !matches!(b[2], b'/' | b'\\') {
              let rest = &p[2..];
              let end = rest.find(['/', '\\']).unwrap_or(rest.len());
              p = &rest[end..];
              format!("//{}/", &rest[..end])
            } else if drive {
              if dir.scheme() == "file" { "///" } else { "/" }.into()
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
        dir.join(&reference).map_err(|e| bad("join failed").with_cause(e))
      }
    }
  }
  pub fn assert_location(url: &Url) -> FsResult<()> {
    let href = url.as_str();
    if !url.path().starts_with('/') && !href.starts_with(&format!("{}://", url.scheme())) {
      return Ok(());
    }
    if url.query().is_some() || url.fragment().is_some() || href.ends_with(['?', '#']) {
      return Err(FsError::invalid_path(Some(url.clone()), format!("query/fragment disallowed: {href}")));
    }
    for seg in url.path().split('/') {
      if seg.to_ascii_lowercase().contains("%2f") {
        return Err(FsError::invalid_path(Some(url.clone()), format!("encoded '/' disallowed: {href}")));
      }
      percent_decode_segment(seg, url)?;
    }
    Ok(())
  }
}

pub mod write {
  use super::{
    entry::{EntryType, Stats},
    error::{FsError, FsErrorCode, FsResult, fserr},
    path::{is_hierarchical, percent_decode_segment},
    provider::{FsProvider, OpContext},
  };
  use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    sync::atomic::{AtomicU64, Ordering},
  };
  use url::Url;
  static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
  pub fn is_temporary_file(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 24 && name[..8].eq_ignore_ascii_case(".cordis-") && name[20..].eq_ignore_ascii_case(".tmp") && b[8..20].iter().all(u8::is_ascii_hexdigit)
  }
  fn random_u48() -> u64 {
    let mut h = RandomState::new().build_hasher();
    h.write_u64(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
    h.finish() & ((1u64 << 48) - 1)
  }
  pub fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
    let raw = url.path().rsplit('/').next().unwrap_or(url.path());
    let leaf = percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned()).trim_end_matches(['.', ' ']).to_ascii_lowercase();
    let mut id = random_u48();
    loop {
      let name = format!(".cordis-{id:012x}.tmp");
      let cand = url.join(&name).map_err(|e| FsError::not_supported(Some(url.clone()), format!("cannot stage beside {url}")).with_cause(e))?;
      if name != leaf && occupied.is_none_or(|o| o.as_str() != cand.as_str()) {
        return Ok(cand);
      }
      id = (id + 1) & ((1u64 << 48) - 1);
    }
  }
  pub(super) async fn stat_opt(url: &Url, prov: &dyn FsProvider, follow: bool, ctx: &OpContext) -> FsResult<Option<Stats>> {
    if !prov.supported_ops().stat {
      return Ok(None);
    }
    match prov.stat(url.clone(), follow, ctx).await {
      Ok(s) => Ok(Some(s)),
      Err(e) if e.code == FsErrorCode::NotFound => Ok(None),
      Err(e) => Err(e),
    }
  }
  pub(super) async fn resolve_write_target(
    url: &Url, prefix: &str, prov: &dyn FsProvider, owns: &(impl Fn(&Url) -> bool + ?Sized), staged: bool, exclusive: bool, ctx: &OpContext,
  ) -> FsResult<(Url, Option<Stats>)> {
    let chk = |d: &Url| if staged && !is_hierarchical(d) { Err(FsError::not_supported(Some(url.clone()), format!("cannot stage beside {d}"))) } else { Ok(()) };
    if is_hierarchical(url) && url.path().ends_with('/') {
      return Ok((url.clone(), None));
    }
    if !prov.supported_ops().realpath {
      chk(url)?;
      return Ok((url.clone(), stat_opt(url, prov, false, ctx).await?));
    }
    let stats = stat_opt(url, prov, false, ctx).await?;
    if exclusive && stats.is_some() {
      chk(url)?;
      return Ok((url.clone(), stats));
    }
    let parents = is_hierarchical(url) && !prefix.is_empty() && url.as_str().len() > prefix.len() && url.as_str()[prefix.len()..].contains('/');
    if !parents && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Symlink) {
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
      let base = prov.realpath(pu, ctx).await?.url;
      let b = base.as_str().trim_end_matches('/');
      if dest.as_str() == b {
        if let Ok(u) = Url::parse(prefix) {
          dest = u;
        }
      } else if let Some(r) = dest.as_str().strip_prefix(b).and_then(|s| s.strip_prefix('/'))
        && let Ok(u) = Url::parse(&format!("{prefix}{r}"))
      {
        dest = u;
      }
    }
    if !owns(&dest) {
      return Err(fserr(FsErrorCode::CrossesDevices, url, format!("cross-mount write {url} -> {dest}")));
    }
    if is_hierarchical(&dest) && dest.path().ends_with('/') {
      return Ok((dest, None));
    }
    chk(&dest)?;
    Ok((dest.clone(), stat_opt(&dest, prov, false, ctx).await?))
  }
}

pub mod provider {
  use super::{
    entry::{DirEntry, FileTimes, ReadOptions, RealpathResult, ResolveAndStatResult, StatOptions, Stats, TransferOptions, WriteResult},
    error::{FsError, FsResult},
    intercept::FsPolicy,
    path::{append_encoded_segments, is_trailing_dir, split_parent_leaf},
    watcher::{WatchDisposer, Watcher},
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
    while let Some(c) = s.next().await {
      let chunk = c?;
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

pub mod ref_ {
  use super::{
    Fs, decode_utf8_strip_bom,
    entry::{FileTimes, VersionedText, WriteOptions, WriteResult},
    error::{FsError, FsResult},
    path::percent_decode_segment,
    provider::{ByteStream, collect_stream},
  };
  use std::fmt;
  use url::Url;
  pub enum WriteSource {
    Bytes(Vec<u8>),
    Stream(ByteStream),
  }
  impl From<Vec<u8>> for WriteSource {
    fn from(b: Vec<u8>) -> Self {
      Self::Bytes(b)
    }
  }
  impl From<&[u8]> for WriteSource {
    fn from(b: &[u8]) -> Self {
      Self::Bytes(b.to_vec())
    }
  }
  impl From<String> for WriteSource {
    fn from(t: String) -> Self {
      Self::Bytes(t.into_bytes())
    }
  }
  impl From<&str> for WriteSource {
    fn from(t: &str) -> Self {
      Self::Bytes(t.as_bytes().to_vec())
    }
  }
  impl From<ByteStream> for WriteSource {
    fn from(s: ByteStream) -> Self {
      Self::Stream(s)
    }
  }
  #[derive(Clone)]
  pub struct FileRef {
    fs: Fs,
    url: Url,
    range: Option<(Option<i64>, Option<i64>)>,
  }
  impl FileRef {
    pub(super) fn new(fs: Fs, url: Url) -> Self {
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
      self.fs.read_text_with_version_url(&self.url, self.range, if_match).await
    }
    fn reject_slice(&self, action: &str) -> FsResult<()> {
      if self.range.is_some() { Err(FsError::invalid_path(Some(self.url.clone()), format!("cannot {action} a slice"))) } else { Ok(()) }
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
}

pub mod intercept {
  use super::{
    error::FsResult,
    path::{normalize_prefix, path_prefix_match},
  };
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
  impl BitOr for FsPermissionSet {
    type Output = Self;
    fn bitor(self, r: Self) -> Self {
      Self(self.0 | r.0)
    }
  }
  impl BitOrAssign for FsPermissionSet {
    fn bitor_assign(&mut self, r: Self) {
      self.0 |= r.0;
    }
  }
  impl BitAnd for FsPermissionSet {
    type Output = Self;
    fn bitand(self, r: Self) -> Self {
      Self(self.0 & r.0)
    }
  }
  impl BitAndAssign for FsPermissionSet {
    fn bitand_assign(&mut self, r: Self) {
      self.0 &= r.0;
    }
  }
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
          for a in lhs {
            let Ok(na) = normalize_prefix(&a.prefix, true, "intercept") else {
              continue;
            };
            for b in rhs {
              let perms = a.permissions & b.permissions;
              if perms.is_empty() {
                continue;
              }
              let Ok(nb) = normalize_prefix(&b.prefix, true, "intercept") else {
                continue;
              };
              let p = if prefix_contains(&na, &nb) {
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
    let min_len = s.find(':').map_or(0, |colon| {
      let rest = &s[colon + 1..];
      if let Some(after) = rest.strip_prefix("//") {
        after.find('/').map_or(s.len(), |rel| colon + 3 + rel + 1)
      } else if rest.starts_with('/') {
        colon + 2
      } else {
        colon + 1
      }
    });
    let mut end = s.len();
    while end > min_len && s.as_bytes()[end - 1] == b'/' {
      end -= 1;
    }
    &s[..end]
  }
  fn prefix_contains(outer: &str, inner: &str) -> bool {
    if outer.is_empty() {
      return true;
    }
    if inner.is_empty() {
      return false;
    }
    if let Some(os) = outer.strip_suffix(':') {
      return inner.strip_suffix(':').map_or_else(|| inner.split(':').next() == Some(os), |s| s == os);
    }
    if inner.ends_with(':') {
      return false;
    }
    let (o, i) = (trim_prefix_key(outer), trim_prefix_key(inner));
    if o.ends_with('/') { i.starts_with(o) } else { path_prefix_match(o, i) }
  }
  #[derive(Debug, Clone, Default)]
  struct PolicyNode {
    perms: FsPermissionSet,
    prefix: Option<String>,
    children: HashMap<String, PolicyNode>,
  }
  fn url_segments(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once(':')?;
    if let Some(after) = rest.strip_prefix("//") {
      match after.find('/') {
        Some(slash) => Some((scheme, &rest[..2 + slash], after[slash + 1..].trim_end_matches('/'))),
        None => Some((scheme, rest, "")),
      }
    } else if let Some(after) = rest.strip_prefix('/') {
      Some((scheme, "/", after.trim_end_matches('/')))
    } else {
      Some((scheme, "", rest.trim_end_matches('/')))
    }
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
        for r in &norm {
          if r.permissions.is_empty() {
            continue;
          }
          if r.prefix.is_empty() {
            catch_all |= r.permissions;
          } else if let Some(sc) = r.prefix.strip_suffix(':') {
            *schemes.entry(sc.to_owned()).or_insert(FsPermissionSet::NONE) |= r.permissions;
          } else if let Some((sc, root_seg, tail)) = url_segments(&r.prefix) {
            let mut node = prefixes.entry(sc.to_owned()).or_default();
            for seg in (!root_seg.is_empty()).then_some(root_seg).into_iter().chain((!tail.is_empty()).then(|| tail.split('/')).into_iter().flatten()) {
              node = node.children.entry(seg.to_owned()).or_default();
            }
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
    fn walk_trie<'m>(root: &'m PolicyNode, root_seg: &str, tail: &str, mut f: impl FnMut(&'m str, FsPermissionSet) -> bool) -> bool {
      let mut node = root;
      for seg in (!root_seg.is_empty()).then_some(root_seg).into_iter().chain((!tail.is_empty()).then(|| tail.split('/')).into_iter().flatten()) {
        let Some(next) = node.children.get(seg) else {
          return false;
        };
        node = next;
        if !node.perms.is_empty()
          && let Some(prefix) = node.prefix.as_deref()
          && f(prefix, node.perms)
        {
          return true;
        }
      }
      false
    }
    pub fn permits(&self, url: &Url, req: FsPermissionSet) -> bool {
      if self.unrestricted || req.is_empty() {
        return true;
      }
      let mut g = self.catch_all;
      if g.contains(req) {
        return true;
      }
      let sc = url.scheme();
      if let Some(&perms) = self.schemes.get(sc) {
        g |= perms;
        if g.contains(req) {
          return true;
        }
      }
      let (Some(root), Some((_, root_seg, tail))) = (self.prefixes.get(sc), url_segments(url.as_str())) else {
        return false;
      };
      Self::walk_trie(root, root_seg, tail, |_, perms| {
        g |= perms;
        g.contains(req)
      })
    }
    pub(super) fn requires_local_confinement(&self, url: &Url, req: FsPermissionSet) -> bool {
      if self.unrestricted || req.is_empty() || url.scheme() != "file" {
        return false;
      }
      let mut g = self.catch_all;
      if g.contains(req) {
        return false;
      }
      if let Some(&perms) = self.schemes.get("file") {
        g |= perms;
        if g.contains(req) {
          return false;
        }
      }
      true
    }
    pub fn confinement_root(&self, url: &Url, req: FsPermissionSet) -> Option<Url> {
      if !self.requires_local_confinement(url, req) {
        return None;
      }
      let mut g = self.catch_all;
      if let Some(&perms) = self.schemes.get("file") {
        g |= perms;
      }
      let (root, (_, root_seg, tail)) = (self.prefixes.get("file")?, url_segments(url.as_str())?);
      let mut best: Option<&str> = None;
      Self::walk_trie(root, root_seg, tail, |prefix, perms| {
        g |= perms;
        if g.contains(req) {
          best = Some(prefix);
          return true;
        }
        false
      });
      Url::parse(best?).ok()
    }
  }
}

pub mod watcher {
  use super::{
    error::FsError,
    filter::WatchFilter,
    intercept::{FsPermissionSet, FsPolicy},
    write::is_temporary_file,
  };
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
      if ready {
        cb();
      }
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
        let evs = Self::collect_hooks(&s.hooks, |h| if let Hook::Event(f) = h { Some(Arc::clone(f)) } else { None });
        let chs = if ev.is_file() { Self::collect_hooks(&s.hooks, |h| if let Hook::Change(f) = h { Some(Arc::clone(f)) } else { None }) } else { Vec::new() };
        (evs, chs)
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
      if let Some(d) = d {
        d();
      }
      if let Some(u) = u {
        u();
      }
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
    UnclosedBracket { pattern: String },
    UnclosedBrace { pattern: String },
    NestedBraceTooDeep { pattern: String, max_depth: usize },
    PatternTooComplex { pattern: String, max_states: usize },
  }
  impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::UnclosedBracket { pattern } => write!(f, "unclosed '[' in {pattern:?}"),
        Self::UnclosedBrace { pattern } => write!(f, "unclosed '{{' in {pattern:?}"),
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
  enum PatRepr {
    Lit(String),
    Seq(Vec<Pat>),
  }
  #[derive(Debug, Clone)]
  pub struct GlobPattern(PatRepr);
  impl GlobPattern {
    pub fn compile(pat: &str) -> Self {
      let p = pat.trim_end_matches('/');
      Self(as_literal(p, false).map_or_else(|| PatRepr::Seq(parse_seq(p, p, false, 0, true, &mut 0, usize::MAX).unwrap()), PatRepr::Lit))
    }
    pub fn matches(&self, path: &str) -> bool {
      let p = path.trim_start_matches('/');
      match &self.0 {
        PatRepr::Lit(l) => l == p,
        PatRepr::Seq(seq) => match_seq(seq, p),
      }
    }
  }
  #[derive(Debug, Clone, Default)]
  pub struct GlobMatcher {
    literals: HashSet<String>,
    literal_ancestors: HashSet<String>,
    dir_literals: HashSet<String>,
    patterns: Vec<Vec<Pat>>,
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
      raw.iter().for_each(|r| {
        let _ = m.push_raw(r);
      });
      m
    }
    pub fn is_match(&self, path: &str) -> bool {
      let n = path.trim_start_matches('/');
      if n.is_empty() {
        return false;
      }
      if self.literals.contains(n) {
        return true;
      }
      let check = |bucket: Option<&Vec<usize>>| bucket.is_some_and(|b| b.iter().any(|&i| match_seq(&self.patterns[i], n)));
      let first_seg = n.split('/').next().unwrap_or(n);
      if check(self.seg_buckets.get(first_seg)) {
        return true;
      }
      let last_seg = n.rsplit('/').next().unwrap_or(n);
      if let Some((_, ext)) = last_seg.rsplit_once('.')
        && !ext.is_empty()
        && check(self.ext_buckets.get(ext))
      {
        return true;
      }
      if check(self.byte_buckets.get(&n.as_bytes()[0])) {
        return true;
      }
      self.fallback.iter().any(|&i| match_seq(&self.patterns[i], n))
    }
    pub(super) fn is_match_dir(&self, path: &str) -> bool {
      if self.is_match(path) {
        return true;
      }
      let n = path.trim_start_matches('/');
      if n.is_empty() {
        return false;
      }
      if self.dir_literals.contains(n) {
        return true;
      }
      if !self.has_trailing_slash_pat {
        return false;
      }
      let check = |bucket: Option<&Vec<usize>>| bucket.is_some_and(|b| b.iter().any(|&i| match_seq_trailing_slash(&self.patterns[i], n)));
      let first_seg = n.split('/').next().unwrap_or(n);
      if check(self.seg_buckets.get(first_seg)) {
        return true;
      }
      if check(self.byte_buckets.get(&n.as_bytes()[0])) {
        return true;
      }
      self.fallback.iter().any(|&i| match_seq_trailing_slash(&self.patterns[i], n))
    }
    pub fn static_prefix_dirs(&self) -> Vec<String> {
      if self.literals.is_empty() && self.patterns.is_empty() {
        return Vec::new();
      }
      let mut common: Option<Vec<String>> = None;
      for lit in &self.literals {
        let segs = split_valid_prefix_dirs(lit.rsplit_once('/').map_or("", |(d, _)| d));
        update_common_prefix(&mut common, &segs);
        if common.as_ref().is_some_and(Vec::is_empty) {
          return Vec::new();
        }
      }
      for seq in &self.patterns {
        let segs = pat_prefix_dirs(seq);
        update_common_prefix(&mut common, &segs);
        if common.as_ref().is_some_and(Vec::is_empty) {
          return Vec::new();
        }
      }
      common.unwrap_or_default()
    }
    pub fn max_depth(&self) -> Option<usize> {
      if self.literals.is_empty() && self.patterns.is_empty() {
        return Some(0);
      }
      let mut best = 0usize;
      for lit in &self.literals {
        let d = lit.trim_end_matches('/').bytes().filter(|&b| b == b'/').count() + 1;
        best = best.max(d);
      }
      for seq in &self.patterns {
        let d = pat_max_slashes(seq)? + 1;
        best = best.max(d);
      }
      Some(best)
    }
    pub fn can_match_under(&self, dir_rel: &str) -> bool {
      let d = dir_rel.trim_matches('/');
      if d.is_empty() {
        return !self.literals.is_empty() || !self.patterns.is_empty();
      }
      if self.literal_ancestors.contains(d) {
        return true;
      }
      let check = |bucket: Option<&Vec<usize>>| bucket.is_some_and(|b| b.iter().any(|&i| match_prefix_seq(&self.patterns[i], d)));
      let first_seg = d.split('/').next().unwrap_or(d);
      if check(self.seg_buckets.get(first_seg)) {
        return true;
      }
      if check(self.byte_buckets.get(&d.as_bytes()[0])) {
        return true;
      }
      if self.ext_buckets.values().any(|b| b.iter().any(|&i| match_prefix_seq(&self.patterns[i], d))) {
        return true;
      }
      self.fallback.iter().any(|&i| match_prefix_seq(&self.patterns[i], d))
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
        insert_literal_ancestors(&mut self.literal_ancestors, &lit);
        self.literals.insert(lit);
        return Ok(());
      }
      let seq = parse_seq(t, raw, true, 0, true, &mut self.states, MAX_EXPANDED)?;
      if !self.has_trailing_slash_pat && pat_can_end_with_slash(&seq) {
        self.has_trailing_slash_pat = true;
      }
      let idx = self.patterns.len();
      let seg_prefixes = extract_first_segments(&seq);
      let req_ext = extract_required_ext(&seq);
      let req_byte = extract_first_byte(&seq);
      self.patterns.push(seq);
      if let Some(segs) = seg_prefixes {
        for s in segs {
          self.seg_buckets.entry(s).or_default().push(idx);
        }
      } else if let Some(ext) = req_ext {
        self.ext_buckets.entry(ext).or_default().push(idx);
      } else if let Some(b) = req_byte {
        self.byte_buckets.entry(b).or_default().push(idx);
      } else {
        self.fallback.push(idx);
      }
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
    if dir.is_empty() {
      return Vec::new();
    }
    let mut out = Vec::new();
    for seg in dir.split('/') {
      if seg.is_empty() || seg == "." || seg == ".." {
        break;
      }
      out.push(seg.to_owned());
    }
    out
  }
  fn update_common_prefix(common: &mut Option<Vec<String>>, segs: &[String]) {
    match common {
      None => *common = Some(segs.to_vec()),
      Some(cur) => {
        let len = cur.iter().zip(segs.iter()).take_while(|(a, b)| a == b).count();
        cur.truncate(len);
      }
    }
  }
  fn pat_prefix_dirs(seq: &[Pat]) -> Vec<String> {
    let mut lead = String::new();
    let mut idx = 0;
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
      let mut common: Option<Vec<String>> = None;
      for alt in alts {
        let segs = pat_prefix_dirs(alt);
        update_common_prefix(&mut common, &segs);
        if common.as_ref().is_some_and(Vec::is_empty) {
          return Vec::new();
        }
      }
      return common.unwrap_or_default();
    }
    Vec::new()
  }
  fn pat_max_slashes(seq: &[Pat]) -> Option<usize> {
    let mut total = 0usize;
    for p in seq {
      match p {
        Pat::Str(s) => total += s.bytes().filter(|&b| b == b'/').count(),
        Pat::Any | Pat::Star | Pat::Bracket(..) | Pat::Fail => {}
        Pat::AnyStar | Pat::GlobPrefix | Pat::GlobSuffix => return None,
        Pat::Alt(alts) => {
          let mut max_alt = 0usize;
          for alt in alts {
            max_alt = max_alt.max(pat_max_slashes(alt)?);
          }
          total += max_alt;
        }
      }
    }
    Some(total)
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
        Pat::Str(s) => {
          if s.ends_with('/') {
            return true;
          }
          if !s.is_empty() {
            return false;
          }
        }
        Pat::AnyStar | Pat::GlobPrefix | Pat::GlobSuffix => return true,
        Pat::Star => {}
        Pat::Any | Pat::Bracket(..) | Pat::Fail => return false,
        Pat::Alt(alts) => {
          if alts.iter().any(|a| pat_can_end_with_slash(a)) {
            return true;
          }
          if !alts.iter().any(|a| pat_matches_empty(a)) {
            return false;
          }
        }
      }
    }
    false
  }
  fn extract_first_segments(seq: &[Pat]) -> Option<Vec<String>> {
    match seq.first()? {
      Pat::Str(s) => s.split_once('/').map(|(first, _)| vec![first.to_owned()]),
      Pat::Alt(alts) if !alts.is_empty() && matches!(seq.get(1), Some(Pat::Str(s)) if s.starts_with('/')) => {
        let mut out = Vec::with_capacity(alts.len());
        for alt in alts {
          match alt.as_slice() {
            [Pat::Str(s)] if !s.contains('/') && !s.is_empty() => out.push((**s).to_owned()),
            _ => return None,
          }
        }
        Some(out)
      }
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
    match seq.first()? {
      Pat::Str(s) => s.as_bytes().first().copied(),
      _ => None,
    }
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
    let s = if at_start { s.trim_start_matches('/') } else { s };
    let (b, mut i, mut out, mut lit) = (s.as_bytes(), 0, Vec::new(), String::new());
    while i < b.len() {
      *cost = cost.saturating_add(1);
      if *cost > cap {
        return Err(GlobError::PatternTooComplex { pattern: pat.into(), max_states: cap });
      }
      let at_head = at_start && i == 0;
      let tok = match b[i] {
        b'\\' => {
          i += 1;
          match s[i..].chars().next() {
            Some(ch) => {
              i += ch.len_utf8();
              lit.push(ch);
              continue;
            }
            None => Pat::Fail,
          }
        }
        b'{' if braces => match find_brace(&s[i..]) {
          Some((alts, len)) if depth < MAX_BRACE_DEPTH => {
            i += len;
            Pat::Alt(alts.into_iter().map(|a| parse_seq(a, pat, true, depth + 1, at_head, cost, cap)).collect::<Result<_, _>>()?)
          }
          Some(_) => return Err(GlobError::NestedBraceTooDeep { pattern: pat.into(), max_depth: MAX_BRACE_DEPTH }),
          None => {
            i += 1;
            lit.push('{');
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
          i = if is_ds && j < b.len() { j + 1 } else { j };
          if is_ds && i > j {
            Pat::GlobPrefix
          } else if is_ds {
            Pat::AnyStar
          } else {
            Pat::Star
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
            i += 1;
            lit.push('[');
            continue;
          }
        },
        _ => {
          let ch = s[i..].chars().next().unwrap();
          i += ch.len_utf8();
          lit.push(ch);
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
      if v {
        *w |= m;
      } else {
        *w &= !m;
      }
    }
    fn first_set(&self, limit: usize) -> Option<usize> {
      self.words().iter().enumerate().find_map(|(wi, &w)| (w != 0).then(|| (wi << 6) + w.trailing_zeros() as usize).filter(|&idx| idx < limit))
    }
  }
  fn fill_boundaries(cur: &mut BitSet, b: &[u8], from: usize) {
    for (j, &byte) in b.iter().enumerate().skip(from) {
      if (byte & 0xC0) != 0x80 {
        cur.set(j, true);
      }
    }
    cur.set(b.len(), true);
  }
  fn step(seq: &[Pat], text: &str, cur: &mut BitSet) {
    let (b, n) = (text.as_bytes(), text.len());
    for p in seq {
      let Some(first) = cur.first_set(n + 1) else {
        return;
      };
      match p {
        Pat::Str(s) => {
          let (lb, m) = (s.as_bytes(), s.len());
          if m > n {
            cur.words_mut().fill(0);
          } else {
            for i in (0..=n - m).rev() {
              cur.set(i + m, cur.get(i) && &b[i..i + m] == lb);
            }
            for i in 0..m {
              cur.set(i, false);
            }
          }
        }
        Pat::Any | Pat::Bracket(..) => {
          cur.set(n, false);
          for i in (first..n).rev() {
            if !cur.get(i) {
              continue;
            }
            cur.set(i, false);
            let ch = text[i..].chars().next().unwrap();
            let ok = ch != '/'
              && match p {
                Pat::Any => true,
                Pat::Bracket(rs, neg) => rs.iter().any(|&(lo, hi)| ch >= lo && ch <= hi) != *neg,
                _ => false,
              };
            if ok {
              cur.set(i + ch.len_utf8(), true);
            }
          }
        }
        Pat::Star => {
          for i in first..n {
            if cur.get(i) && b[i] != b'/' {
              cur.set(i + if b[i] < 0x80 { 1 } else { text[i..].chars().next().unwrap().len_utf8() }, true);
            }
          }
        }
        Pat::AnyStar => fill_boundaries(cur, b, first),
        Pat::GlobPrefix => {
          for (j, &byte) in b.iter().enumerate().skip(first) {
            if byte == b'/' {
              cur.set(j + 1, true);
            }
          }
        }
        Pat::GlobSuffix => {
          if let Some(j) = (first..n).find(|&i| cur.get(i) && b[i] == b'/') {
            fill_boundaries(cur, b, j + 1);
          }
        }
        Pat::Alt(alts) => {
          let (mut acc, mut sub) = (BitSet::new(n + 1), BitSet::new(n + 1));
          for alt in alts {
            sub.words_mut().copy_from_slice(cur.words());
            step(alt, text, &mut sub);
            for (a, &bw) in acc.words_mut().iter_mut().zip(sub.words()) {
              *a |= bw;
            }
          }
          cur.words_mut().copy_from_slice(acc.words());
        }
        Pat::Fail => cur.words_mut().fill(0),
      }
    }
  }
  fn match_seq(seq: &[Pat], text: &str) -> bool {
    let mut cur = BitSet::new(text.len() + 1);
    cur.set(0, true);
    step(seq, text, &mut cur);
    cur.get(text.len())
  }
  #[inline]
  fn slash_byte(base: &str, idx: usize) -> u8 {
    if idx < base.len() { base.as_bytes()[idx] } else { b'/' }
  }
  fn slash_slice_eq(base: &str, start: usize, needle: &[u8]) -> bool {
    let n = base.len();
    if start + needle.len() <= n {
      &base.as_bytes()[start..start + needle.len()] == needle
    } else {
      let head = n - start;
      base.as_bytes()[start..] == needle[..head] && needle[head] == b'/'
    }
  }
  fn slash_prefix_matches(base: &str, start: usize, needle: &[u8]) -> bool {
    let n = base.len();
    let head = n - start;
    needle.len() > head && needle[..head] == base.as_bytes()[start..] && needle[head] == b'/'
  }
  fn fill_boundaries_slash(cur: &mut BitSet, base: &str, from: usize) {
    let b = base.as_bytes();
    for (j, &byte) in b.iter().enumerate().skip(from) {
      if (byte & 0xC0) != 0x80 {
        cur.set(j, true);
      }
    }
    if from <= b.len() {
      cur.set(b.len(), true);
    }
    cur.set(b.len() + 1, true);
  }
  fn step_trailing_slash(seq: &[Pat], base: &str, cur: &mut BitSet) {
    let (b, blen, total) = (base.as_bytes(), base.len(), base.len() + 1);
    for p in seq {
      let Some(first) = cur.first_set(total + 1) else {
        return;
      };
      match p {
        Pat::Str(s) => {
          let (lb, m) = (s.as_bytes(), s.len());
          if m > total {
            cur.words_mut().fill(0);
          } else {
            for i in (0..=total - m).rev() {
              cur.set(i + m, cur.get(i) && slash_slice_eq(base, i, lb));
            }
            for i in 0..m {
              cur.set(i, false);
            }
          }
        }
        Pat::Any | Pat::Bracket(..) => {
          cur.set(total, false);
          for i in (first..total).rev() {
            if !cur.get(i) {
              continue;
            }
            cur.set(i, false);
            if i == blen {
              continue;
            }
            let ch = base[i..].chars().next().unwrap();
            let ok = ch != '/'
              && match p {
                Pat::Any => true,
                Pat::Bracket(rs, neg) => rs.iter().any(|&(lo, hi)| ch >= lo && ch <= hi) != *neg,
                _ => false,
              };
            if ok {
              cur.set(i + ch.len_utf8(), true);
            }
          }
        }
        Pat::Star => {
          for i in first..blen {
            if cur.get(i) && b[i] != b'/' {
              cur.set(i + if b[i] < 0x80 { 1 } else { base[i..].chars().next().unwrap().len_utf8() }, true);
            }
          }
        }
        Pat::AnyStar => fill_boundaries_slash(cur, base, first),
        Pat::GlobPrefix => {
          for j in first..total {
            if slash_byte(base, j) == b'/' {
              cur.set(j + 1, true);
            }
          }
        }
        Pat::GlobSuffix => {
          if let Some(j) = (first..total).find(|&i| cur.get(i) && slash_byte(base, i) == b'/') {
            fill_boundaries_slash(cur, base, j + 1);
          }
        }
        Pat::Alt(alts) => {
          let (mut acc, mut sub) = (BitSet::new(total + 1), BitSet::new(total + 1));
          for alt in alts {
            sub.words_mut().copy_from_slice(cur.words());
            step_trailing_slash(alt, base, &mut sub);
            for (a, &bw) in acc.words_mut().iter_mut().zip(sub.words()) {
              *a |= bw;
            }
          }
          cur.words_mut().copy_from_slice(acc.words());
        }
        Pat::Fail => cur.words_mut().fill(0),
      }
    }
  }
  fn match_seq_trailing_slash(seq: &[Pat], base: &str) -> bool {
    let mut cur = BitSet::new(base.len() + 2);
    cur.set(0, true);
    step_trailing_slash(seq, base, &mut cur);
    cur.get(base.len() + 1)
  }
  fn step_prefix(seq: &[Pat], base: &str, cur: &mut BitSet, past: &mut bool) {
    let (b, blen, total) = (base.as_bytes(), base.len(), base.len() + 1);
    for p in seq {
      let first = cur.first_set(total + 1);
      if first.is_none() && !*past {
        return;
      }
      match p {
        Pat::Str(s) => {
          let (lb, m) = (s.as_bytes(), s.len());
          if m == 0 {
            continue;
          }
          let mut next_past = *past || cur.get(total);
          if !next_past && let Some(f) = first {
            let start_min = total.saturating_sub(m) + 1;
            for i in f.max(start_min)..total {
              if cur.get(i) && slash_prefix_matches(base, i, lb) {
                next_past = true;
                break;
              }
            }
          }
          if m > total {
            cur.words_mut().fill(0);
          } else {
            for i in (0..=total - m).rev() {
              cur.set(i + m, cur.get(i) && slash_slice_eq(base, i, lb));
            }
            for i in 0..m {
              cur.set(i, false);
            }
          }
          *past = next_past;
        }
        Pat::Any | Pat::Bracket(..) => {
          let can_match_char = match p {
            Pat::Any => true,
            Pat::Bracket(rs, neg) => *neg || rs.iter().any(|&(lo, hi)| lo != '/' || hi != '/'),
            _ => false,
          };
          let next_past = (*past || cur.get(total)) && can_match_char;
          cur.set(total, false);
          if let Some(f) = first {
            for i in (f..total).rev() {
              if !cur.get(i) {
                continue;
              }
              cur.set(i, false);
              if i == blen {
                continue;
              }
              let ch = base[i..].chars().next().unwrap();
              let ok = ch != '/'
                && match p {
                  Pat::Any => true,
                  Pat::Bracket(rs, neg) => rs.iter().any(|&(lo, hi)| ch >= lo && ch <= hi) != *neg,
                  _ => false,
                };
              if ok {
                cur.set(i + ch.len_utf8(), true);
              }
            }
          }
          *past = next_past;
        }
        Pat::Star => {
          if cur.get(total) {
            *past = true;
          }
          if let Some(f) = first {
            for i in f..blen {
              if cur.get(i) && b[i] != b'/' {
                cur.set(i + if b[i] < 0x80 { 1 } else { base[i..].chars().next().unwrap().len_utf8() }, true);
              }
            }
          }
        }
        Pat::AnyStar => {
          if let Some(f) = first {
            fill_boundaries_slash(cur, base, f);
          }
          *past = true;
        }
        Pat::GlobPrefix => {
          if let Some(f) = first {
            for j in f..total {
              if slash_byte(base, j) == b'/' {
                cur.set(j + 1, true);
              }
            }
          }
          if cur.get(total) {
            *past = true;
          }
        }
        Pat::GlobSuffix => {
          if cur.get(total) {
            *past = true;
          }
          if let Some(f) = first
            && let Some(j) = (f..total).find(|&i| cur.get(i) && slash_byte(base, i) == b'/')
          {
            fill_boundaries_slash(cur, base, j + 1);
            *past = true;
          }
        }
        Pat::Alt(alts) => {
          let (mut acc, mut sub) = (BitSet::new(total + 1), BitSet::new(total + 1));
          let mut acc_past = false;
          for alt in alts {
            sub.words_mut().copy_from_slice(cur.words());
            let mut sub_past = *past;
            step_prefix(alt, base, &mut sub, &mut sub_past);
            for (a, &bw) in acc.words_mut().iter_mut().zip(sub.words()) {
              *a |= bw;
            }
            acc_past |= sub_past;
          }
          cur.words_mut().copy_from_slice(acc.words());
          *past = acc_past;
        }
        Pat::Fail => {
          cur.words_mut().fill(0);
          *past = false;
        }
      }
    }
  }
  fn match_prefix_seq(seq: &[Pat], base: &str) -> bool {
    let mut cur = BitSet::new(base.len() + 2);
    cur.set(0, true);
    let mut past = false;
    step_prefix(seq, base, &mut cur, &mut past);
    past
  }
}

pub mod filter {
  use super::{
    error::{FsError, FsResult},
    glob::{GlobPattern, as_literal},
    path::path_prefix_match,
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
    if raw.starts_with('/') {
      return None;
    }
    let mut segs = Vec::new();
    for s in raw.split('/') {
      if s == ".." {
        segs.pop()?;
      } else if !s.is_empty() && s != "." {
        segs.push(s);
      }
    }
    Some(segs)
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
    let entries = match filter {
      WatchFilter::Predicate(p) => return Ok(Arc::clone(p)),
      WatchFilter::Patterns(e) => e,
    };
    let mut rules = Vec::with_capacity(entries.len());
    for entry in entries {
      let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
      let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
      let (mut base, mut lit) = (Vec::new(), true);
      for seg in &segs {
        match as_literal(seg, false) {
          Some(l) => base.push(l),
          None => {
            lit = false;
            break;
          }
        }
      }
      rules.push((neg, base.join("/"), (!segs.is_empty() && !lit).then(|| GlobPattern::compile(&segs.join("/")))));
    }
    Ok(Arc::new(move |path: &str, is_dir: bool| {
      let best = rules.iter().enumerate().rev().find_map(|(i, (_, base, pat))| (path_prefix_match(base, path) && pat.as_ref().is_none_or(|g| matches_upward(g, path, base.len()))).then_some(i));
      if best.is_some_and(|i| !rules[i].0) {
        return true;
      }
      is_dir && rules[best.map_or(0, |i| i + 1)..].iter().any(|(neg, base, _)| !neg && (path_prefix_match(base, path) || path_prefix_match(path, base)))
    }))
  }
}

use entry::{EntryType, FileTimes, MkdirOptions, ReadOptions, ReaddirEntry, RemoveOptions, ResolveAndStatResult, StatOptions, Stats, VersionedText, WalkEntry, WalkOptions, WriteOptions, WriteResult};
use error::{FsError, FsErrorCode, FsResult, fserr};
use glob::GlobMatcher;
use intercept::{FsIntercept, FsPermissionSet, FsPolicy};
use path::{PathInput, append_encoded_segments, assert_location, clamp_range, ensure_trailing_slash, is_hierarchical, is_trailing_dir, normalize_prefix, resolve_path, split_parent_leaf};
use provider::{BoxFuture, ByteStream, FsProvider, OpContext, RangeCapability, ReadResult, SupportedOps, bytes_stream, collect_stream};
use ref_::{FileRef, WriteSource};
use version::match_version;
use watcher::{WatchOptions, Watcher};
use write::{resolve_write_target, stat_opt, temporary_url};

const TEMP_ATTEMPTS: usize = 16;
const RENAME_RETRIES: usize = 10;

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
fn unsup<T>(u: &Url, m: impl Into<String>) -> FsResult<T> {
  Err(FsError::not_supported(Some(u.clone()), m))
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
    if chk(self.provider.supported_ops()) { Ok(()) } else { unsup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)) }
  }
}
#[derive(Default)]
struct MountTable {
  catch_all: Option<Mount>,
  schemes: HashMap<String, Mount>,
  prefixes: HashMap<String, BTreeMap<String, Mount>>,
}
impl MountTable {
  fn any_existing_prefix(&self) -> Option<String> {
    self.catch_all.as_ref().or_else(|| self.schemes.values().next()).map(|m| m.prefix.clone()).or_else(|| self.prefixes.values().find_map(|map| map.keys().next().cloned()))
  }
  fn insert(&mut self, m: Mount) -> Result<(), String> {
    let p = m.prefix.as_str();
    if p.is_empty() {
      if let Some(existing) = self.any_existing_prefix() {
        return Err(existing);
      }
      self.catch_all = Some(m);
      return Ok(());
    }
    if let Some(existing) = &self.catch_all {
      return Err(existing.prefix.clone());
    }
    if let Some(sc) = p.strip_suffix(':') {
      if let Some(existing) = self.schemes.get(sc) {
        return Err(existing.prefix.clone());
      }
      if let Some(existing) = self.prefixes.get(sc).and_then(|map| map.keys().next()) {
        return Err(existing.clone());
      }
      self.schemes.insert(sc.to_owned(), m);
      return Ok(());
    }
    let (sc, _) = p.split_once(':').unwrap_or(("", p));
    if let Some(existing) = self.schemes.get(sc) {
      return Err(existing.prefix.clone());
    }
    let map = self.prefixes.entry(sc.to_owned()).or_default();
    if let Some((k, _)) = map.range::<str, _>((Bound::Unbounded, Bound::Included(p))).next_back()
      && p.starts_with(k.as_str())
    {
      return Err(k.clone());
    }
    if let Some((k, _)) = map.range::<str, _>((Bound::Included(p), Bound::Unbounded)).next()
      && k.starts_with(p)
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
      let (sc, _) = prefix.split_once(':').unwrap_or(("", prefix));
      if let Some(map) = self.prefixes.get_mut(sc) {
        map.remove(prefix);
        if map.is_empty() {
          self.prefixes.remove(sc);
        }
      }
    }
  }
  fn match_url(&self, url: &Url) -> Option<Mount> {
    if let Some(m) = &self.catch_all {
      return Some(m.clone());
    }
    let sc = url.scheme();
    if let Some(m) = self.schemes.get(sc) {
      return Some(m.clone());
    }
    let (map, s) = (self.prefixes.get(sc)?, url.as_str());
    if let Some((k, m)) = map.range::<str, _>((Bound::Unbounded, Bound::Included(s))).next_back()
      && s.starts_with(k.as_str())
    {
      return Some(m.clone());
    }
    map.get(&format!("{s}/")).cloned()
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
      fs.unmount_prefix(&self.prefix);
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
  if !is_hierarchical(&url) {
    return Err(fserr(FsErrorCode::InvalidPath, &url, format!("invalid base URL {url}")));
  }
  url.set_query(None);
  url.set_fragment(None);
  ensure_trailing_slash(&mut url);
  assert_location(&url)?;
  Ok(url)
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
    Err(e) => {
      let t = String::from_utf8_lossy(e.as_bytes());
      t.strip_prefix('\u{FEFF}').unwrap_or(&t).to_owned()
    }
  }
}
fn conf_root(policy: Option<&FsPolicy>, url: &Url, req: FsPermissionSet, op: &str) -> FsResult<Option<PathBuf>> {
  let Some(pol) = policy else {
    return Ok(None);
  };
  if !pol.requires_local_confinement(url, req) {
    return Ok(None);
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    let root = pol.confinement_root(url, req).and_then(|u| u.to_file_path().ok()).ok_or_else(|| FsError::intercept_denied(Some(url.clone()), format!("policy denied {op}() for {url}")))?;
    Ok(Some(root))
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = op;
    Ok(None)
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
    return FsError::intercept_denied(Some(requested.clone()), format!("policy denied {op}()"));
  }
  if policy.is_some() && err.code == FsErrorCode::InterceptDenied {
    err.url = Some(Box::new(requested.clone()));
  }
  err
}
async fn resolve_policy_url_with(policy: Option<&FsPolicy>, m: &Mount, url: &Url, req: FsPermissionSet, op: &str, follow_leaf: bool) -> FsResult<Url> {
  let Some(pol) = policy else {
    return Ok(url.clone());
  };
  if !m.provider.supported_ops().realpath {
    return Ok(url.clone());
  }
  let p = m.provider.as_ref();
  let map_err = |e: FsError| {
    let mut e = redact_err(Some(pol), e, url, req, op);
    if e.code == FsErrorCode::InterceptDenied {
      e.url = Some(Box::new(url.clone()));
    }
    e
  };
  let c = if !follow_leaf
    && let Some((par, leaf, tr)) = split_parent_leaf(url)
    && pol.permits(&par, req)
  {
    let ctx = op_ctx(conf_root(Some(pol), &par, req, op)?);
    let cp = canonicalize_for_policy(p, &par, pol, req, &ctx).await.map_err(map_err)?;
    append_encoded_segments(&cp, &[leaf], tr)
  } else {
    let ctx = op_ctx(conf_root(Some(pol), url, req, op)?);
    canonicalize_for_policy(p, url, pol, req, &ctx).await.map_err(map_err)?
  };
  if !pol.permits(&c, req) {
    return Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied {op}() for {c}")));
  }
  Ok(c)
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
  async fn next_item(&mut self) -> Option<FsResult<WalkEntry>> {
    if self.done || self.opts.max_entries.is_some_and(|m| self.yielded >= m) {
      self.done = true;
      return None;
    }
    if let Some(root_url) = self.init_root.take() {
      if let Err(e) = self.fs.check_policy(&root_url, FsPermissionSet::READ, "walk") {
        self.done = true;
        return Some(Err(e));
      }
      if self.opts.max_depth == Some(0) {
        self.done = true;
        return None;
      }
      let prefix = std::mem::take(&mut self.static_prefix);
      if prefix.is_empty() {
        let canon_url = if self.opts.follow_symlinks {
          match self.fs.realpath(&root_url).await {
            Ok(mut canon) => {
              ensure_trailing_slash(&mut canon);
              self.visited.insert(canon.clone());
              Some(canon)
            }
            Err(e) => {
              self.done = true;
              return Some(Err(e));
            }
          }
        } else {
          None
        };
        self.stack.push(WalkDirFrame { url: root_url, canon_url, rel_prefix: String::new(), depth: 1, ignore_missing: false });
      } else {
        let mut cur_dir_url = root_url;
        let mut cur_rel = String::new();
        let mut pending_matches = Vec::new();
        let mut verified_dir = false;
        let check_stat = !self.opts.follow_symlinks;
        for (idx, seg) in prefix.iter().enumerate() {
          let seg_depth = idx + 1;
          if self.opts.max_depth.is_some_and(|m| seg_depth > m) {
            self.done = true;
            return None;
          }
          if !cur_rel.is_empty() {
            cur_rel.push('/');
          }
          cur_rel.push_str(seg);
          if self.is_excluded(&cur_rel, true) {
            self.done = true;
            return None;
          }
          let entry_url = match resolve_path([seg.as_str()], Some(&cur_dir_url)) {
            Ok(u) => u,
            Err(e) => {
              self.done = true;
              return Some(Err(e));
            }
          };
          let mut dir_url = entry_url.clone();
          ensure_trailing_slash(&mut dir_url);
          if !self.permits_read(&entry_url) || !self.permits_read(&dir_url) {
            self.done = true;
            return None;
          }
          if check_stat {
            match self.fs.stat(&entry_url, StatOptions { follow: false }).await {
              Ok(st) if st.entry_type == EntryType::Directory => {
                verified_dir = true;
              }
              Ok(_) => {
                self.done = true;
                return None;
              }
              Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory | FsErrorCode::InterceptDenied) => {
                self.done = true;
                return None;
              }
              Err(e) if e.code == FsErrorCode::NotSupported => {
                verified_dir = false;
              }
              Err(e) => {
                self.done = true;
                return Some(Err(e));
              }
            }
          }
          if self.opts.include_dirs && seg_depth >= self.opts.min_depth && self.matcher.as_ref().is_none_or(|m| m.is_match(&cur_rel)) {
            pending_matches.push(WalkEntry { url: entry_url, relative_path: cur_rel.clone(), entry_type: EntryType::Directory, depth: seg_depth });
          }
          cur_dir_url = dir_url;
        }
        let canon_url = if self.opts.follow_symlinks {
          match self.fs.realpath(&cur_dir_url).await {
            Ok(mut canon) => {
              ensure_trailing_slash(&mut canon);
              if !self.permits_read(&canon) {
                self.done = true;
                return None;
              }
              self.visited.insert(canon.clone());
              Some(canon)
            }
            Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory | FsErrorCode::InterceptDenied) => {
              self.done = true;
              return None;
            }
            Err(e) => {
              self.done = true;
              return Some(Err(e));
            }
          }
        } else {
          None
        };
        if !pending_matches.is_empty() && !verified_dir {
          match self.fs.stat(&cur_dir_url, StatOptions { follow: self.opts.follow_symlinks }).await {
            Ok(st) if st.entry_type == EntryType::Directory => {}
            Ok(_) => {
              self.done = true;
              return None;
            }
            Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory | FsErrorCode::InterceptDenied) => {
              self.done = true;
              return None;
            }
            Err(e) if e.code == FsErrorCode::NotSupported => {}
            Err(e) => {
              self.done = true;
              return Some(Err(e));
            }
          }
        }
        self.prefix_pending.extend(pending_matches);
        let prefix_depth = prefix.len();
        if self.can_descend(&cur_rel, prefix_depth) {
          self.stack.push(WalkDirFrame { url: cur_dir_url, canon_url, rel_prefix: cur_rel, depth: 1 + prefix_depth, ignore_missing: true });
        }
      }
    }
    if let Some(entry) = self.prefix_pending.pop_front() {
      self.yielded += 1;
      return Some(Ok(entry));
    }
    loop {
      if let Some((name, raw_type)) = self.pending.pop_front() {
        let frame = self.cur_frame.as_ref().unwrap();
        let depth = frame.depth;
        let is_dir = raw_type == EntryType::Directory;
        let rel = if frame.rel_prefix.is_empty() { name.clone() } else { format!("{}/{name}", frame.rel_prefix) };
        if self.is_excluded(&rel, is_dir) {
          continue;
        }
        match raw_type {
          EntryType::Directory => {
            let descend = self.can_descend(&rel, depth);
            let yield_dir = depth >= self.opts.min_depth && self.opts.include_dirs && self.matcher.as_ref().is_none_or(|m| m.is_match(&rel));
            if !descend && !yield_dir && !self.opts.follow_symlinks {
              continue;
            }
            let url = match resolve_path([name.as_str()], Some(&frame.url)) {
              Ok(u) => u,
              Err(e) => return Some(Err(e)),
            };
            if !self.permits_read(&url) {
              continue;
            }
            let canon_child = if self.opts.follow_symlinks {
              if let Some(base_canon) = frame.canon_url.as_ref() {
                let mut canon = match resolve_path([name.as_str()], Some(base_canon)) {
                  Ok(u) => u,
                  Err(e) => return Some(Err(e)),
                };
                ensure_trailing_slash(&mut canon);
                if !self.permits_read(&canon) || !self.visited.insert(canon.clone()) {
                  continue;
                }
                Some(canon)
              } else {
                None
              }
            } else {
              None
            };
            if descend {
              self.push_dir(url.clone(), canon_child, rel.clone(), depth);
            }
            if yield_dir {
              self.yielded += 1;
              return Some(Ok(WalkEntry { url, relative_path: rel, entry_type: EntryType::Directory, depth }));
            }
          }
          EntryType::Symlink if self.opts.follow_symlinks => {
            let descend = self.can_descend(&rel, depth);
            let can_yield = depth >= self.opts.min_depth && self.matcher.as_ref().is_none_or(|m| m.is_match(&rel));
            if !descend && !can_yield {
              continue;
            }
            let url = match resolve_path([name.as_str()], Some(&frame.url)) {
              Ok(u) => u,
              Err(e) => return Some(Err(e)),
            };
            if !self.permits_read(&url) {
              continue;
            }
            let entry_type = match self.fs.realpath(&url).await {
              Ok(mut canon) => {
                if !self.permits_read(&canon) {
                  continue;
                }
                match self.fs.stat(&canon, StatOptions { follow: true }).await {
                  Ok(st) if st.entry_type == EntryType::Directory => {
                    if self.is_excluded(&rel, true) {
                      continue;
                    }
                    ensure_trailing_slash(&mut canon);
                    if !self.permits_read(&canon) || !self.visited.insert(canon.clone()) {
                      continue;
                    }
                    if descend {
                      self.push_dir(url.clone(), Some(canon), rel.clone(), depth);
                    }
                    EntryType::Directory
                  }
                  Ok(st) => st.entry_type,
                  Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
                  Err(e) if e.code == FsErrorCode::NotFound => EntryType::Symlink,
                  Err(e) => return Some(Err(e)),
                }
              }
              Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
              Err(e) if e.code == FsErrorCode::NotFound => EntryType::Symlink,
              Err(e) => return Some(Err(e)),
            };
            if can_yield && (entry_type != EntryType::Directory || self.opts.include_dirs) {
              self.yielded += 1;
              return Some(Ok(WalkEntry { url, relative_path: rel, entry_type, depth }));
            }
          }
          other => {
            if depth < self.opts.min_depth || !self.matcher.as_ref().is_none_or(|m| m.is_match(&rel)) {
              continue;
            }
            let url = match resolve_path([name.as_str()], Some(&frame.url)) {
              Ok(u) => u,
              Err(e) => return Some(Err(e)),
            };
            if !self.permits_read(&url) {
              continue;
            }
            self.yielded += 1;
            return Some(Ok(WalkEntry { url, relative_path: rel, entry_type: other, depth }));
          }
        }
        continue;
      }
      self.cur_frame = None;
      if !self.frame_dirs.is_empty() {
        self.stack.extend(self.frame_dirs.drain(..).rev());
      }
      let frame = self.stack.pop()?;
      if !self.permits_read(&frame.url) {
        continue;
      }
      let mut stream = match self.fs.readdir_stream(&frame.url).await {
        Ok(s) => s,
        Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
        Err(e) if frame.ignore_missing && matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => continue,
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
      self.pending = VecDeque::from(entries);
      self.cur_frame = Some(frame);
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
  fn new_with_base(base_url: Option<Url>) -> Self {
    let st = FsState { next_mount_id: 1, next_watcher_id: 1, mounts: MountTable::default(), watchers: HashMap::new() };
    Self { inner: Arc::new(FsInner { base_url, state: RwLock::new(st) }), base_url: None, policy: None }
  }
  pub fn new() -> Self {
    Self::new_with_base(None)
  }
  pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
    Ok(Self::new_with_base(Some(norm_base(resolve_path(base, None)?)?)))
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
  fn unmount_prefix(&self, prefix: &str) {
    write(&self.inner.state).mounts.remove(prefix);
    self.reroute_watchers();
  }
  fn match_mount(&self, url: &Url) -> Option<Mount> {
    read(&self.inner.state).mounts.match_url(url)
  }
  fn route(&self, url: &Url) -> FsResult<Mount> {
    self.match_mount(url).ok_or_else(|| fserr(FsErrorCode::NoProvider, url, format!("no provider for {url}")))
  }
  fn check_policy(&self, url: &Url, req: FsPermissionSet, op: &str) -> FsResult<()> {
    if self.policy.as_ref().is_none_or(|p| p.permits(url, req)) { Ok(()) } else { Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied {op}() for {url}"))) }
  }
  fn redact_policy_err(&self, err: FsError, requested: &Url, req: FsPermissionSet, op: &str) -> FsError {
    redact_err(self.policy.as_deref(), err, requested, req, op)
  }
  pub fn resolve(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    self.resolve_from(p, self.base_url())
  }
  pub fn resolve_from(&self, p: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
    let u = resolve_path(p, base)?;
    assert_location(&u)?;
    Ok(u)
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
  async fn read_text_with_version_url(&self, u: &Url, range: Option<(Option<i64>, Option<i64>)>, im: Option<String>) -> FsResult<VersionedText> {
    let r = self.open_read(u, range, im)?.await?;
    Ok(VersionedText { text: decode_utf8_strip_bom(collect_stream(r.stream).await?), version: r.version })
  }
  fn read_stream(&self, u: &Url, range: Option<(Option<i64>, Option<i64>)>, im: Option<String>) -> FsResult<ByteStream> {
    let open = self.open_read(u, range, im)?;
    Ok(Box::pin(stream::once(open).flat_map(|r| match r {
      Ok(rd) => rd.stream,
      Err(e) => Box::pin(stream::once(async move { Err(e) })),
    })))
  }
  pub async fn set_permissions(&self, p: impl Into<PathInput>, mode: u32) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.set_permissions, "set_permissions", true).await?;
    m.provider.set_permissions(c, mode, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "set_permissions"))
  }
  pub async fn truncate(&self, p: impl Into<PathInput>, len: u64) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.truncate, "truncate", true).await?;
    m.provider.truncate(c, len, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "truncate"))
  }
  pub async fn set_times(&self, p: impl Into<PathInput>, times: FileTimes) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.set_times, "set_times", true).await?;
    m.provider.set_times(c, times, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "set_times"))
  }
  pub async fn mkdir(&self, p: impl Into<PathInput>, opts: MkdirOptions) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.mkdir, "mkdir", true).await?;
    m.provider.mkdir(c, opts.recursive, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "mkdir"))
  }
  pub async fn remove(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::WRITE, |o| o.remove, "remove", false).await?;
    match m.provider.remove(c, opts.recursive, &ctx).await {
      Ok(()) => Ok(()),
      Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
      Err(e) => Err(self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "remove")),
    }
  }
  async fn target_is_absent(&self, m: &Mount, url: &Url, op: &str) -> bool {
    if !m.provider.supported_ops().stat {
      return false;
    }
    let Ok(canon) = self.resolve_policy_url(m, url, FsPermissionSet::WRITE, op, false).await else {
      return false;
    };
    let Ok(root) = conf_root(self.policy.as_deref(), &canon, FsPermissionSet::WRITE, op) else {
      return false;
    };
    let ctx = op_ctx(root);
    matches!(m.provider.stat(canon, false, &ctx).await, Err(e) if e.code == FsErrorCode::NotFound)
  }
  async fn copy_stream(&self, from: &Url, to: &Url) -> FsResult<u64> {
    let rd = self.open_read(from, None, None)?.await?;
    let dm = self.route(to)?;
    let cleanup_target = self.target_is_absent(&dm, to, "copy").await;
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
    let ctx = OpContext::confined_pair(conf_root(self.policy.as_deref(), &cf, src.2, op)?, conf_root(self.policy.as_deref(), &ct, dst.2, op)?);
    Ok((cf, ct, ctx))
  }
  pub async fn copy(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<u64> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    self.check_policy(&from, FsPermissionSet::READ, "copy")?;
    self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
    let (sm, dm) = (self.route(&from)?, self.route(&to)?);
    if sm.id == dm.id && sm.provider.supported_ops().copy {
      let (cf, ct, ctx) = self.prep_pair((&sm, &from, FsPermissionSet::READ), (&dm, &to, FsPermissionSet::WRITE), "copy", true).await?;
      return sm.provider.copy(cf, ct, &ctx).await.map_err(|e| self.redact_policy_err(e, &from, FsPermissionSet::READ, "copy"));
    }
    self.copy_stream(&from, &to).await
  }
  pub async fn symlink(&self, target: impl Into<String>, link: impl Into<PathInput>) -> FsResult<()> {
    let (target, u) = (target.into(), self.resolve(link)?);
    if target.is_empty() {
      return Err(FsError::invalid_path(Some(u), "empty symlink target"));
    }
    self.check_policy(&u, FsPermissionSet::WRITE, "symlink")?;
    let m = self.route(&u)?;
    m.require_op(|o| o.symlink, "symlink", &u)?;
    let c = self.resolve_policy_url(&m, &u, FsPermissionSet::WRITE, "symlink", false).await?;
    let ctx = op_ctx(conf_root(self.policy.as_deref(), &c, FsPermissionSet::WRITE, "symlink")?);
    if self.policy.is_some() {
      let parent = split_parent_leaf(&c).map_or_else(|| c.clone(), |(p, _, _)| p);
      let resolved = resolve_path(target.as_str(), Some(&parent))?;
      self.check_policy(&resolved, FsPermissionSet::READ, "symlink")?;
    }
    m.provider.symlink(target, c, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::WRITE, "symlink"))
  }
  pub async fn read_link(&self, p: impl Into<PathInput>) -> FsResult<String> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.read_link, "read_link", false).await?;
    m.provider.read_link(c, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::READ, "read_link"))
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
          for ent in self.readdir(&src_dir).await? {
            let child_src = resolve_path([ent.name.as_str()], Some(&src_dir))?;
            let child_dst = resolve_path([ent.name.as_str()], Some(&dst_dir))?;
            self.copy_tree(child_src, child_dst, sm.clone(), dm.clone()).await?;
          }
          Ok(())
        }
        EntryType::Symlink if sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink => self.symlink(self.read_link(&from).await?, &to).await,
        _ => self.copy_stream(&from, &to).await.map(|_| ()),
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
    sm.provider.rename(cf, ct, &ctx).await
  }
  pub async fn stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
    let u = self.resolve(p)?;
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.stat, "stat", opts.follow || is_trailing_dir(&u)).await?;
    m.provider.stat(c, opts.follow, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::READ, "stat"))
  }
  pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
    match self.stat(p, StatOptions::default()).await {
      Ok(_) => Ok(true),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(false),
      Err(e) => Err(e),
    }
  }
  async fn readdir_stream(&self, url: &Url) -> FsResult<provider::DirEntryStream> {
    let mut dir_url = url.clone();
    if !is_hierarchical(&dir_url) {
      return Err(fserr(FsErrorCode::InvalidPath, &dir_url, format!("non-hierarchical {dir_url}")));
    }
    ensure_trailing_slash(&mut dir_url);
    let (m, c, ctx) = self.prep_confined(&dir_url, FsPermissionSet::READ, |o| o.readdir, "readdir", true).await?;
    m.provider.readdir(c, &ctx).await.map_err(|e| self.redact_policy_err(e, &dir_url, FsPermissionSet::READ, "readdir"))
  }
  pub async fn readdir(&self, p: impl Into<PathInput>) -> FsResult<Vec<ReaddirEntry>> {
    let url = self.resolve(p)?;
    let (mut st, mut out) = (self.readdir_stream(&url).await?, Vec::new());
    while let Some(item) = st.next().await {
      let e = item?;
      out.push(ReaddirEntry { name: e.name, entry_type: e.entry_type });
    }
    Ok(out)
  }
  fn walk_stream(&self, root: PathInput, matcher: Option<GlobMatcher>, empty_glob: bool, mut opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    let mut root_url = match self.resolve(root) {
      Ok(u) => u,
      Err(e) => return err_stream(e),
    };
    if !is_hierarchical(&root_url) {
      return err_stream(fserr(FsErrorCode::InvalidPath, &root_url, format!("non-hierarchical {root_url}")));
    }
    ensure_trailing_slash(&mut root_url);
    let exclude = if opts.exclude.is_empty() {
      None
    } else {
      match compile_glob(&opts.exclude) {
        Ok(m) => Some(m),
        Err(e) => return err_stream(e),
      }
    };
    if empty_glob {
      return match self.check_policy(&root_url, FsPermissionSet::READ, "glob") {
        Ok(()) => Box::pin(stream::empty()),
        Err(e) => err_stream(e),
      };
    }
    if let Some(m_depth) = matcher.as_ref().and_then(GlobMatcher::max_depth) {
      opts.max_depth = Some(opts.max_depth.map_or(m_depth, |o| o.min(m_depth)));
    }
    let static_prefix = matcher.as_ref().map(GlobMatcher::static_prefix_dirs).unwrap_or_default();
    let state = WalkState {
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
    };
    Box::pin(stream::unfold(state, |mut st| async move { st.next_item().await.map(|item| (item, st)) }))
  }
  pub fn walk(&self, root: impl Into<PathInput>, opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    self.walk_stream(root.into(), None, false, opts)
  }
  pub fn glob(&self, root: impl Into<PathInput>, patterns: &[String], opts: WalkOptions) -> BoxStream<'static, FsResult<WalkEntry>> {
    if patterns.is_empty() {
      return self.walk_stream(root.into(), None, true, opts);
    }
    let matcher = match compile_glob(patterns) {
      Ok(m) => m,
      Err(e) => return err_stream(e),
    };
    self.walk_stream(root.into(), Some(matcher), false, opts)
  }
  pub async fn realpath(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let u = self.resolve(p)?;
    self.check_policy(&u, FsPermissionSet::READ, "realpath")?;
    let m = self.route(&u)?;
    if !m.provider.supported_ops().realpath {
      return Ok(u);
    }
    let direct_root = if m.provider.capabilities().local_confinement { conf_root(self.policy.as_deref(), &u, FsPermissionSet::READ, "realpath")? } else { None };
    let (c, ctx) = if direct_root.is_some() {
      (u.clone(), op_ctx(direct_root))
    } else {
      let c = self.resolve_policy_url(&m, &u, FsPermissionSet::READ, "realpath", true).await?;
      let root = conf_root(self.policy.as_deref(), &c, FsPermissionSet::READ, "realpath")?;
      (c, op_ctx(root))
    };
    let r = m.provider.realpath(c, &ctx).await.map_err(|e| self.redact_policy_err(e, &u, FsPermissionSet::READ, "realpath"))?.url;
    self.check_policy(&r, FsPermissionSet::READ, "realpath")?;
    Ok(r)
  }
  pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
    let base_url = match intercept.base_url() {
      Some(u) => Some(norm_base(u.clone())?),
      None => self.base_url.clone(),
    };
    let merged = match &self.policy {
      Some(e) => e.intercept().intersect(&intercept),
      None => intercept,
    };
    let policy = (!merged.is_unrestricted()).then(|| FsPolicy::compile(merged).map(Arc::new)).transpose()?;
    Ok(Self { inner: Arc::clone(&self.inner), base_url, policy })
  }
  pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
    if self.policy.is_some() {
      return Err(FsError::intercept_denied(None, format!("mount denied for {prefix}")));
    }
    let key = normalize_prefix(prefix, false, "mount")?;
    {
      let mut st = write(&self.inner.state);
      let id = st.next_mount_id;
      if let Err(other) = st.mounts.insert(Mount { id, prefix: key.clone(), provider }) {
        return Err(FsError::new(FsErrorCode::AlreadyExists, None, format!("mount {key} overlaps {other}")));
      }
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
    if m.provider.capabilities().local_confinement
      && let Some(root) = conf_root(self.policy.as_deref(), url, req, name)?
    {
      return Ok((m, url.clone(), OpContext::confined(root)));
    }
    let c = self.resolve_policy_url(&m, url, req, name, fl).await?;
    let root = conf_root(self.policy.as_deref(), &c, req, name)?;
    Ok((m, c, op_ctx(root)))
  }
  pub async fn resolve_and_stat(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    let (m, c, ctx) = self.prep_confined(&u, FsPermissionSet::READ, |o| o.stat, "resolve_and_stat", fl).await?;
    let res = m.provider.resolve_and_stat(c, fl, &ctx).await.map_err(|err| self.redact_policy_err(err, &u, FsPermissionSet::READ, "resolve_and_stat"))?;
    self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat")?;
    Ok(res)
  }
  pub async fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions) -> FsResult<Vec<FsResult<ResolveAndStatResult>>> {
    if urls.is_empty() {
      return Ok(Vec::new());
    }
    let mut routed = Vec::with_capacity(urls.len());
    for u in urls {
      assert_location(u)?;
      self.check_policy(u, FsPermissionSet::READ, "resolve_and_stat_batch")?;
      let m = self.route(u)?;
      m.require_op(|o| o.stat, "resolve_and_stat_batch", u)?;
      routed.push((m, conf_root(self.policy.as_deref(), u, FsPermissionSet::READ, "resolve_and_stat_batch")?));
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
          match self.resolve_policy_url(m, u, FsPermissionSet::READ, "resolve_and_stat_batch", opts.follow || is_trailing_dir(u)).await {
            Ok(c) => {
              dispatch.push(c);
              pre.push(Ok(()));
            }
            Err(e) => pre.push(Err(e)),
          }
        }
      } else {
        dispatch.extend_from_slice(slice);
        pre.resize_with(slice.len(), || Ok(()));
      }
      let ctx = op_ctx(root.clone());
      let mut batch = if dispatch.is_empty() { Vec::new() } else { m.provider.resolve_and_stat_batch(&dispatch, opts, &ctx).await }.into_iter();
      for (u, p) in slice.iter().zip(pre) {
        out.push(p.and_then(|()| check_item(batch.next(), u)));
      }
      start = end;
    }
    Ok(out)
  }
  fn open_read(&self, url: &Url, range: Option<(Option<i64>, Option<i64>)>, if_match: Option<String>) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
    self.check_policy(url, FsPermissionSet::READ, "read")?;
    let mount = self.route(url)?;
    mount.require_op(|o| o.read, "read", url)?;
    let (ops, caps) = (mount.provider.supported_ops(), mount.provider.capabilities());
    let (ver_stat, native) = (has_ver_stat(mount.provider.as_ref()), if_match.is_some() && caps.conditional.read);
    if if_match.is_some() && !native && !ver_stat {
      return unsup(url, "conditional read not supported");
    }
    let (url, policy) = (url.clone(), self.policy.clone());
    Ok(async move {
      let p = mount.provider.as_ref();
      let direct_root = if caps.local_confinement { conf_root(policy.as_deref(), &url, FsPermissionSet::READ, "read")? } else { None };
      let (req_url, url, ctx) = if direct_root.is_some() {
        (url.clone(), url, op_ctx(direct_root))
      } else {
        let req_url = url.clone();
        let c = resolve_policy_url_with(policy.as_deref(), &mount, &url, FsPermissionSet::READ, "read", true).await?;
        let root = conf_root(policy.as_deref(), &c, FsPermissionSet::READ, "read")?;
        (req_url, c, op_ctx(root))
      };
      let mut st = None;
      if if_match.is_some() && !native {
        let s = p.stat(url.clone(), true, &ctx).await.map_err(|e| redact_err(policy.as_deref(), e, &req_url, FsPermissionSet::READ, "read"))?;
        if let Some(ref exp) = if_match {
          match_version(&url, Some(&s), exp, &mount.prefix)?;
        }
        st = Some(s);
      }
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
    if opts.exclusive && opts.if_match.is_some() {
      return Err(fserr(FsErrorCode::InvalidPath, url, "cannot combine exclusive and ifMatch"));
    }
    if opts.atomic && opts.append {
      return Err(fserr(FsErrorCode::InvalidPath, url, "cannot combine atomic and append"));
    }
    let mount = self.route(url)?;
    mount.require_op(|o| o.write, "write", url)?;
    let p = mount.provider.as_ref();
    let (caps, ops) = (p.capabilities(), p.supported_ops());
    if opts.append && !caps.append {
      return unsup(url, "append not supported");
    }
    if opts.exclusive && !caps.exclusive {
      return unsup(url, "exclusive write not supported");
    }
    let staged = opts.atomic && !caps.atomic;
    if staged && (opts.exclusive || !caps.exclusive || !ops.rename || !ops.remove) {
      return unsup(url, "atomic write not supported");
    }
    let native = opts.if_match.is_some() && !staged && caps.conditional.write;
    if opts.if_match.is_some() && !native && !has_ver_stat(p) {
      return unsup(url, "conditional write not supported");
    }
    let body = match source {
      WriteSource::Bytes(b) => WriteBody::Bytes(b),
      WriteSource::Stream(s) => WriteBody::Stream(Arc::new(Mutex::new(StreamSlot { stream: Some(s), polled: false }))),
    };
    let mut fwd = WriteOptions { atomic: opts.atomic && !staged, if_match: native.then(|| opts.if_match.clone()).flatten(), ..opts.clone() };
    if !staged && caps.local_confinement {
      let direct_root = if let Some(pol) = self.policy.as_deref() {
        if opts.atomic {
          if is_hierarchical(url) && url.path().ends_with('/') {
            return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
          }
          let cand = temporary_url(url, None)?;
          if !pol.permits(&cand, FsPermissionSet::WRITE) {
            return Err(FsError::intercept_denied(Some(url.clone()), format!("policy denied write() for {url}")));
          }
          conf_root(Some(pol), &cand, FsPermissionSet::WRITE, "write")?
        } else {
          conf_root(Some(pol), url, FsPermissionSet::WRITE, "write")?
        }
      } else {
        None
      };
      if let Some(root) = direct_root {
        let ctx = OpContext::confined(root);
        return p.write(url.clone(), body.take(), fwd, &ctx).await.map_err(|e| self.redact_policy_err(e, url, FsPermissionSet::WRITE, "write"));
      }
    }
    let canon = self.resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", !opts.exclusive).await?;
    let canon_ctx = op_ctx(conf_root(self.policy.as_deref(), &canon, FsPermissionSet::WRITE, "write")?);
    if !staged && !(opts.exclusive && ops.realpath) {
      if opts.if_match.is_some() && !native {
        check_ver(p, &mount.prefix, &canon, opts.if_match.as_deref(), true, &canon_ctx).await?;
        if is_hierarchical(&canon) && canon.path().ends_with('/') {
          return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
        }
      }
      return p.write(canon, body.take(), fwd, &canon_ctx).await;
    }
    let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
    let (dest, stats) = match resolve_write_target(&canon, &mount.prefix, p, &owns, staged, opts.exclusive, &canon_ctx).await {
      Ok(v) => v,
      Err(err) => {
        if let Some(ref exp) = opts.if_match
          && err.code == FsErrorCode::NotFound
        {
          match_version(url, None, exp, &mount.prefix)?;
        }
        return Err(err);
      }
    };
    self.check_policy(&dest, FsPermissionSet::WRITE, "write")?;
    if let Some(ref exp) = opts.if_match {
      match_version(&dest, stats.as_ref(), exp, &mount.prefix)?;
    }
    if (is_hierarchical(&dest) && dest.path().ends_with('/')) || stats.as_ref().map(|s| s.entry_type) == Some(EntryType::Directory) {
      return Err(fserr(FsErrorCode::IsADirectory, url, "expected file"));
    }
    if opts.exclusive && stats.is_some() {
      return Err(fserr(FsErrorCode::AlreadyExists, &dest, "file exists"));
    }
    let dest_root = conf_root(self.policy.as_deref(), &dest, FsPermissionSet::WRITE, "write")?;
    let dest_ctx = op_ctx(dest_root.clone());
    if !staged {
      return p.write(dest, body.take(), fwd, &dest_ctx).await;
    }
    if let Some(ref s) = stats {
      if s.entry_type != EntryType::File {
        return unsup(url, format!("cannot replace {:?}", s.entry_type));
      }
      if s.mode.is_some_and(|m| (m & 0o222) == 0) {
        return Err(fserr(FsErrorCode::PermissionDenied, &dest, "permission denied"));
      }
    }
    fwd.exclusive = true;
    fwd.mode = opts.mode.or_else(|| stats.as_ref().and_then(|s| s.mode));
    let (mut temp, mut temp_root) = (None, None);
    for attempt in 0..TEMP_ATTEMPTS {
      let cand = temporary_url(&dest, None)?;
      if !owns(&cand) {
        return unsup(url, "cannot stage in mount");
      }
      let tr = conf_root(self.policy.as_deref(), &cand, FsPermissionSet::WRITE, "write")?;
      let tr_ctx = op_ctx(tr.clone());
      match p.write(cand.clone(), body.take(), fwd.clone(), &tr_ctx).await {
        Ok(_) => {
          (temp, temp_root) = (Some(cand), tr);
          break;
        }
        Err(e) if e.code == FsErrorCode::AlreadyExists => {
          if !body.can_retry() || attempt + 1 >= TEMP_ATTEMPTS {
            return Err(e);
          }
        }
        Err(e) => {
          let _ = p.remove(cand, false, &tr_ctx).await;
          return Err(e);
        }
      }
    }
    let temp = temp.unwrap();
    let rename_ctx = OpContext::confined_pair(temp_root.clone(), dest_root);
    let commit: FsResult<WriteResult> = async {
      for r in 0.. {
        if opts.if_match.is_some() {
          check_ver(p, &mount.prefix, &dest, opts.if_match.as_deref(), false, &dest_ctx).await?;
        }
        match p.rename(temp.clone(), dest.clone(), &rename_ctx).await {
          Ok(()) => return Ok(WriteResult::default()),
          Err(e) if r < RENAME_RETRIES && e.code == FsErrorCode::Busy => sleep_ms(20 * (r as u64 + 1)).await,
          Err(e) => return Err(e),
        }
      }
      unreachable!()
    }
    .await;
    if commit.is_err() {
      let temp_ctx = op_ctx(temp_root);
      let _ = p.remove(temp, false, &temp_ctx).await;
    }
    commit
  }
  fn reroute_watchers(&self) {
    let (mut disp, mut conn) = (Vec::new(), Vec::new());
    {
      let mut st = write(&self.inner.state);
      let FsState { mounts, watchers, .. } = &mut *st;
      watchers.retain(|_, (weak, mid)| {
        let Some(w) = weak.upgrade().filter(|w| !w.is_closed()) else {
          return false;
        };
        let matched = mounts.match_url(w.url());
        let nid = matched.as_ref().map(|m| m.id);
        if nid == *mid {
          return true;
        }
        if let Some(old) = w.set_disposer(None) {
          disp.push(old);
        }
        *mid = nid;
        if let Some(m) = matched {
          conn.push((w, m));
        }
        true
      });
    }
    disp.into_iter().for_each(|d| d());
    for (w, m) in conn {
      if w.is_closed() {
        continue;
      }
      if let Err(e) = m.require_op(|o| o.watch, "watch", w.url()) {
        w.emit_error(e);
        continue;
      }
      match m.provider.watch(Arc::clone(&w)) {
        Ok(d) => {
          if let Some(old) = w.set_disposer(Some(d)) {
            old();
          }
        }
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
    if let Some(pol) = self.policy.as_deref()
      && mount.provider.supported_ops().realpath
    {
      let r = mount
        .provider
        .resolve_watch_url_with_policy(&url, Some(pol))
        .ok_or_else(|| FsError::intercept_denied(Some(url.clone()), "provider missing resolve_watch_url()"))?
        .map_err(|e| self.redact_policy_err(e, &url, FsPermissionSet::WATCH, "watch"))?;
      self.check_policy(&r, FsPermissionSet::WATCH, "watch")?;
      url = r;
    }
    let w = Arc::new(Watcher::new(url, opts).with_policy(self.policy.clone()));
    let d = mount.provider.watch(Arc::clone(&w))?;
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
    if let Some(u) = w.set_unregister(Some(Box::new(move || {
      if let Some(i) = wi.upgrade() {
        write(&i.state).watchers.remove(&id);
      }
    }))) {
      u();
    }
    Ok(w)
  }
  pub fn watch(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    self.start_watcher(&mount, url, opts)
  }
  pub async fn watch_async(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    #[cfg(not(target_arch = "wasm32"))]
    {
      let (fs, url_err) = (self.clone(), url.clone());
      tokio::task::spawn_blocking(move || fs.start_watcher(&mount, url, opts)).await.map_err(|e| fserr(FsErrorCode::Unknown, &url_err, format!("watch setup task failed: {e}")))?
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.start_watcher(&mount, url, opts)
    }
  }
}
