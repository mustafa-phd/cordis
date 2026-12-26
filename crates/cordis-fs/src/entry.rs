pub use cordis_integrity::{DirEntry, EntryType, Stats};
use serde::{Deserialize, Serialize};
use url::Url;
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTimes {
  pub accessed_ms: Option<i64>,
  pub modified_ms: Option<i64>,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CopyOptions {
  pub recursive: bool,
  pub force: bool,
  pub error_on_exist: bool,
  pub dereference: bool,
  pub preserve_timestamps: bool,
  pub exclude: Vec<String>,
}
impl Default for CopyOptions {
  fn default() -> Self {
    Self { recursive: false, force: true, error_on_exist: false, dereference: false, preserve_timestamps: false, exclude: Vec::new() }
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
#[serde(default)]
pub struct OpenOptions {
  pub read: bool,
  pub write: bool,
  pub append: bool,
  pub create: bool,
  pub create_new: bool,
  pub truncate: bool,
  pub mode: Option<u32>,
  pub if_match: Option<String>,
}
macro_rules! bool_setters {
  ($($field:ident),+ $(,)?) => {
    $(pub fn $field(mut self, value: bool) -> Self {
      self.$field = value;
      self
    })+
  };
}
impl OpenOptions {
  pub fn new() -> Self {
    Self::default()
  }
  bool_setters!(read, write, append, create, create_new, truncate);
  pub fn mode(mut self, mode: u32) -> Self {
    self.mode = Some(mode);
    self
  }
  pub fn if_match(mut self, version: impl Into<String>) -> Self {
    self.if_match = Some(version.into());
    self
  }
  pub(crate) fn wants_write(&self) -> bool {
    self.write || self.append || self.create || self.create_new || self.truncate
  }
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatFs {
  #[serde(rename = "type")]
  pub fs_type: u64,
  pub bsize: u64,
  pub blocks: u64,
  pub bfree: u64,
  pub bavail: u64,
  pub files: u64,
  pub ffree: u64,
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
#[serde(default)]
pub struct WalkOptions {
  pub min_depth: usize,
  pub max_depth: Option<usize>,
  pub follow_symlinks: bool,
  pub include_dirs: bool,
  pub contents_first: bool,
  pub max_entries: Option<usize>,
  pub exclude: Vec<String>,
  pub sort: bool,
  pub same_file_system: bool,
  pub stat: bool,
}
impl Default for WalkOptions {
  fn default() -> Self {
    Self { min_depth: 0, max_depth: None, follow_symlinks: false, include_dirs: true, contents_first: false, max_entries: None, exclude: Vec::new(), sort: true, same_file_system: false, stat: false }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkEntry {
  pub url: Url,
  pub relative_path: String,
  pub entry_type: EntryType,
  pub depth: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub stat: Option<Stats>,
}
pub fn now_millis() -> i64 {
  cordis_core::now_epoch_ms() as i64
}

use crate::error::{FsErrorCode, FsResult, ensure, fserr, inv_path, not_sup};

pub(crate) fn clamp_range(start: Option<i64>, end: Option<i64>, len: u64) -> (u64, u64) {
  let c = |v: i64| if v < 0 { len.saturating_sub(v.unsigned_abs()) } else { (v as u64).min(len) };
  let a = start.map_or(0, c);
  (a, end.map_or(len, c).max(a))
}
pub(crate) fn validate_write_opts(opts: &WriteOptions, url: &Url) -> FsResult<()> {
  ensure(!(opts.exclusive && opts.if_match.is_some()), || inv_path(url, "cannot combine exclusive and ifMatch"))?;
  ensure(!(opts.atomic && opts.append), || inv_path(url, "cannot combine atomic and append"))
}
pub(crate) fn validate_open_opts(opts: &OpenOptions, url: &Url) -> FsResult<()> {
  ensure(opts.read || opts.write || opts.append, || inv_path(url, "open requires at least one of read, write, or append"))?;
  ensure(!(opts.create_new && opts.if_match.is_some()), || inv_path(url, "cannot combine create_new and if_match"))?;
  ensure(!((opts.create || opts.create_new || opts.truncate) && !(opts.write || opts.append)), || inv_path(url, "create/truncate requires write or append"))
}
pub(crate) fn validate_atomic_target(stats: Option<&Stats>, req_url: &Url, dest_url: &Url, exclusive: bool) -> FsResult<()> {
  if let Some(st) = stats {
    ensure(st.entry_type != EntryType::Directory, || fserr(FsErrorCode::IsADirectory, req_url, "is a directory"))?;
    ensure(!exclusive, || fserr(FsErrorCode::AlreadyExists, dest_url, "file exists"))?;
    ensure(st.entry_type == EntryType::File, || not_sup(req_url, format!("cannot replace {:?}", st.entry_type)))?;
    ensure(st.mode.is_none_or(|m| (m & 0o222) != 0), || fserr(FsErrorCode::PermissionDenied, dest_url, "permission denied"))?;
  }
  Ok(())
}
pub(crate) fn match_version(url: &Url, stats: Option<&Stats>, if_match: &str, prefix: &str) -> FsResult<()> {
  let s = stats.ok_or_else(|| fserr(FsErrorCode::VersionMismatch, url, format!("missing {url}")))?;
  ensure(s.entry_type == EntryType::File, || fserr(FsErrorCode::VersionMismatch, url, format!("{url} is {:?}", s.entry_type)))?;
  match s.version.as_deref() {
    None => Err(fserr(FsErrorCode::Unknown, url, format!("{prefix} reports no version for {url}"))),
    Some(v) if v != if_match => Err(fserr(FsErrorCode::VersionMismatch, url, format!("{v:?} != {if_match:?}"))),
    Some(_) => Ok(()),
  }
}
