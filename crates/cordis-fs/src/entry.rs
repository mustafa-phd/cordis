pub use cordis_integrity::{DirEntry, EntryType, Stats};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{
  cmp::Ordering,
  fmt,
  ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign},
  sync::Arc,
};
use url::Url;

/// Permission check flags for [`crate::Fs::access`], matching Node.js / POSIX `access(2)` modes
/// (`F_OK`, `R_OK`, `W_OK`, `X_OK`) and bitwise combinations thereof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccessMode(u8);

impl AccessMode {
  /// Check file existence (`F_OK`).
  pub const F_OK: Self = Self(0);
  /// Alias for [`Self::F_OK`].
  pub const EXISTS: Self = Self::F_OK;
  /// Check execute/search permission (`X_OK`).
  pub const X_OK: Self = Self(1);
  /// Alias for [`Self::X_OK`].
  pub const EXECUTE: Self = Self::X_OK;
  /// Check write permission (`W_OK`).
  pub const W_OK: Self = Self(2);
  /// Alias for [`Self::W_OK`].
  pub const WRITE: Self = Self::W_OK;
  /// Check read permission (`R_OK`).
  pub const R_OK: Self = Self(4);
  /// Alias for [`Self::R_OK`].
  pub const READ: Self = Self::R_OK;
  /// Check both read and write permissions (`R_OK | W_OK`).
  pub const READ_WRITE: Self = Self(Self::R_OK.0 | Self::W_OK.0);
  /// Check read, write, and execute permissions (`R_OK | W_OK | X_OK`).
  pub const ALL: Self = Self(Self::R_OK.0 | Self::W_OK.0 | Self::X_OK.0);
  /// Backward-compatible alias for [`Self::W_OK`].
  #[allow(non_upper_case_globals)]
  pub const Write: Self = Self::W_OK;

  pub const fn bits(self) -> u8 {
    self.0
  }
  pub const fn from_bits_truncate(bits: u8) -> Self {
    Self(bits & Self::ALL.0)
  }
  pub const fn contains(self, other: Self) -> bool {
    (self.0 & other.0) == other.0
  }
  pub const fn intersects(self, other: Self) -> bool {
    (self.0 & other.0) != 0
  }
  pub const fn union(self, other: Self) -> Self {
    Self(self.0 | other.0)
  }
  pub const fn intersection(self, other: Self) -> Self {
    Self(self.0 & other.0)
  }
  pub const fn is_exists_only(self) -> bool {
    self.0 == 0
  }
  pub const fn wants_read(self) -> bool {
    self.contains(Self::R_OK)
  }
  pub const fn wants_write(self) -> bool {
    self.contains(Self::W_OK)
  }
  pub const fn wants_execute(self) -> bool {
    self.contains(Self::X_OK)
  }
}

impl Default for AccessMode {
  fn default() -> Self {
    Self::W_OK
  }
}

impl BitOr for AccessMode {
  type Output = Self;
  fn bitor(self, rhs: Self) -> Self {
    Self(self.0 | rhs.0)
  }
}
impl BitOrAssign for AccessMode {
  fn bitor_assign(&mut self, rhs: Self) {
    self.0 |= rhs.0;
  }
}
impl BitAnd for AccessMode {
  type Output = Self;
  fn bitand(self, rhs: Self) -> Self {
    Self(self.0 & rhs.0)
  }
}
impl BitAndAssign for AccessMode {
  fn bitand_assign(&mut self, rhs: Self) {
    self.0 &= rhs.0;
  }
}

impl Serialize for AccessMode {
  fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u8(self.0)
  }
}

impl<'de> Deserialize<'de> for AccessMode {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct AccessModeVisitor;
    impl de::Visitor<'_> for AccessModeVisitor {
      type Value = AccessMode;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an access mode bitmask (0..=7) or mode string (exists, read, write, execute)")
      }
      fn visit_u8<E: de::Error>(self, v: u8) -> Result<Self::Value, E> {
        if v <= AccessMode::ALL.0 { Ok(AccessMode(v)) } else { Err(E::custom(format!("invalid access mode bits: {v}"))) }
      }
      fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        if v <= u64::from(AccessMode::ALL.0) { Ok(AccessMode(v as u8)) } else { Err(E::custom(format!("invalid access mode bits: {v}"))) }
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        match v.to_ascii_lowercase().as_str() {
          "exists" | "f_ok" => Ok(AccessMode::F_OK),
          "read" | "r_ok" => Ok(AccessMode::R_OK),
          "write" | "w_ok" => Ok(AccessMode::W_OK),
          "execute" | "exec" | "x_ok" => Ok(AccessMode::X_OK),
          "rw" | "read_write" => Ok(AccessMode::READ_WRITE),
          "all" | "rwx" => Ok(AccessMode::ALL),
          _ => Err(E::custom(format!("invalid access mode: {v:?}"))),
        }
      }
    }
    if deserializer.is_human_readable() { deserializer.deserialize_any(AccessModeVisitor) } else { deserializer.deserialize_u8(AccessModeVisitor) }
  }
}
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
#[serde(default)]
pub struct MkdirOptions {
  pub recursive: bool,
  pub mode: Option<u32>,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveOptions {
  pub recursive: bool,
  pub force: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyFilterEntry<'a> {
  pub src: &'a Url,
  pub dest: &'a Url,
  pub relative_path: &'a str,
  pub entry_type: EntryType,
  pub depth: usize,
}
pub type CopyFilter = Arc<dyn Fn(&CopyFilterEntry<'_>) -> bool + Send + Sync>;
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CopyOptions {
  pub recursive: bool,
  pub force: bool,
  pub error_on_exist: bool,
  pub exclusive: bool,
  pub atomic: bool,
  pub dereference: bool,
  pub preserve_timestamps: bool,
  pub exclude: Vec<String>,
  #[serde(skip)]
  pub filter: Option<CopyFilter>,
}
impl Default for CopyOptions {
  fn default() -> Self {
    Self { recursive: false, force: true, error_on_exist: false, exclusive: false, atomic: false, dereference: false, preserve_timestamps: false, exclude: Vec::new(), filter: None }
  }
}
impl CopyOptions {
  pub fn filter<F>(mut self, f: F) -> Self
  where
    F: Fn(&CopyFilterEntry<'_>) -> bool + Send + Sync + 'static,
  {
    self.filter = Some(Arc::new(f));
    self
  }
  #[inline]
  pub(crate) fn is_no_clobber(&self) -> bool {
    !self.force || self.exclusive
  }
  #[inline]
  pub(crate) fn is_error_on_exist(&self) -> bool {
    self.error_on_exist || self.exclusive
  }
}
struct FnDebug;
impl fmt::Debug for FnDebug {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("<fn>")
  }
}
fn opt_arc_ptr_eq<T: ?Sized>(a: Option<&Arc<T>>, b: Option<&Arc<T>>) -> bool {
  match (a, b) {
    (Some(x), Some(y)) => Arc::ptr_eq(x, y),
    (None, None) => true,
    _ => false,
  }
}
macro_rules! impl_opts_debug_eq {
  ($ty:ident, fields: [$($field:ident),+ $(,)?], fns: [$($fn_field:ident),+ $(,)?]) => {
    impl fmt::Debug for $ty {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!($ty))
          $(.field(stringify!($field), &self.$field))+
          $(.field(stringify!($fn_field), &self.$fn_field.as_ref().map(|_| FnDebug)))+
          .finish()
      }
    }
    impl PartialEq for $ty {
      fn eq(&self, other: &Self) -> bool {
        $(self.$field == other.$field &&)+ $(opt_arc_ptr_eq(self.$fn_field.as_ref(), other.$fn_field.as_ref()))&&+
      }
    }
    impl Eq for $ty {}
  };
}
impl_opts_debug_eq!(CopyOptions, fields: [recursive, force, error_on_exist, exclusive, atomic, dereference, preserve_timestamps, exclude], fns: [filter]);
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkFilterEntry<'a> {
  pub name: &'a str,
  pub relative_path: &'a str,
  pub entry_type: EntryType,
  pub depth: usize,
}
pub type WalkFilter = Arc<dyn Fn(&WalkFilterEntry<'_>) -> bool + Send + Sync>;
pub type WalkComparator = Arc<dyn Fn(&DirEntry, &DirEntry) -> Ordering + Send + Sync>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WalkOptions {
  pub min_depth: usize,
  pub max_depth: Option<usize>,
  pub follow_symlinks: bool,
  pub include_dirs: bool,
  pub contents_first: bool,
  pub max_entries: Option<usize>,
  pub max_open: usize,
  pub threads: usize,
  pub exclude: Vec<String>,
  pub sort: bool,
  pub same_file_system: bool,
  pub stat: bool,
  pub ignore_hidden: bool,
  pub gitignore: bool,
  pub parents: bool,
  pub git_exclude: bool,
  pub git_global: bool,
  pub ignore: bool,
  pub custom_ignore_filenames: Vec<String>,
  #[serde(skip)]
  pub filter_entry: Option<WalkFilter>,
  #[serde(skip)]
  pub sort_by: Option<WalkComparator>,
}
impl Default for WalkOptions {
  fn default() -> Self {
    Self {
      min_depth: 0,
      max_depth: None,
      follow_symlinks: false,
      include_dirs: true,
      contents_first: false,
      max_entries: None,
      max_open: 10,
      threads: 1,
      exclude: Vec::new(),
      sort: true,
      same_file_system: false,
      stat: false,
      ignore_hidden: false,
      gitignore: false,
      parents: false,
      git_exclude: false,
      git_global: false,
      ignore: false,
      custom_ignore_filenames: Vec::new(),
      filter_entry: None,
      sort_by: None,
    }
  }
}
impl WalkOptions {
  bool_setters!(ignore_hidden, gitignore, parents, git_exclude, git_global, ignore);
  pub fn custom_ignore_filenames<I, S>(mut self, filenames: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    self.custom_ignore_filenames = filenames.into_iter().map(Into::into).collect();
    self
  }
  pub fn add_custom_ignore_filename(mut self, filename: impl Into<String>) -> Self {
    self.custom_ignore_filenames.push(filename.into());
    self
  }
  #[inline]
  pub(crate) fn has_dir_ignore_files(&self) -> bool {
    self.gitignore || self.ignore || !self.custom_ignore_filenames.is_empty()
  }
  #[inline]
  pub(crate) fn needs_ancestor_ignores(&self) -> bool {
    (self.parents && self.has_dir_ignore_files()) || self.git_exclude || self.git_global
  }
  pub(crate) fn dir_ignore_filenames(&self) -> impl Iterator<Item = &str> {
    self.gitignore.then_some(".gitignore").into_iter().chain(self.ignore.then_some(".ignore")).chain(self.custom_ignore_filenames.iter().map(String::as_str))
  }
  pub fn max_open(mut self, max_open: usize) -> Self {
    self.max_open = max_open.max(1);
    self
  }
  pub fn threads(mut self, threads: usize) -> Self {
    self.threads = threads;
    self
  }
  pub fn filter_entry<F>(mut self, f: F) -> Self
  where
    F: Fn(&WalkFilterEntry<'_>) -> bool + Send + Sync + 'static,
  {
    self.filter_entry = Some(Arc::new(f));
    self
  }
  pub fn sort_by<F>(mut self, f: F) -> Self
  where
    F: Fn(&DirEntry, &DirEntry) -> Ordering + Send + Sync + 'static,
  {
    self.sort_by = Some(Arc::new(f));
    self
  }
}
impl_opts_debug_eq!(WalkOptions, fields: [min_depth, max_depth, follow_symlinks, include_dirs, contents_first, max_entries, max_open, threads, exclude, sort, same_file_system, stat, ignore_hidden, gitignore, parents, git_exclude, git_global, ignore, custom_ignore_filenames], fns: [filter_entry, sort_by]);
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
pub(crate) fn validate_walk_opts(opts: &WalkOptions, url: &Url) -> FsResult<()> {
  for name in &opts.custom_ignore_filenames {
    ensure(!name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\') && !name.contains('\0'), || {
      inv_path(url, format!("invalid custom ignore filename: {name:?}"))
    })?;
  }
  Ok(())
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
