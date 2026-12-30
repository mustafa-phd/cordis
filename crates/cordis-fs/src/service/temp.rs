use super::{FileRef, Fs, OpenedFile, WriteSource};
use crate::{
  FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsResult, OpenOptions, PathInput, RemoveOptions, WriteResult,
  error::{ensure, fserr, inv_path},
  path::{assert_location, resolve_path},
};
use futures_util::StreamExt;
use std::fmt;
use url::Url;

pub(super) const DEFAULT_TEMP_RAND_BYTES: usize = 6;
pub(super) const MAX_TEMP_RAND_BYTES: usize = 64;

/// Builder for creating temporary files or directories via [`Fs`] or [`TempDir`]
/// with customizable prefix, suffix, random byte length, Unix permissions, and
/// automatic-cleanup toggle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TempFileBuilder {
  pub(super) prefix: String,
  pub(super) suffix: String,
  pub(super) rand_bytes: usize,
  pub(super) mode: Option<u32>,
  pub(super) cleanup: bool,
}
impl Default for TempFileBuilder {
  fn default() -> Self {
    Self::new()
  }
}
impl TempFileBuilder {
  pub fn new() -> Self {
    Self { prefix: String::new(), suffix: String::new(), rand_bytes: DEFAULT_TEMP_RAND_BYTES, mode: None, cleanup: true }
  }
  pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
    self.prefix = prefix.into();
    self
  }
  pub fn suffix(mut self, suffix: impl Into<String>) -> Self {
    self.suffix = suffix.into();
    self
  }
  pub fn rand_bytes(mut self, rand_bytes: usize) -> Self {
    self.rand_bytes = rand_bytes;
    self
  }
  pub fn permissions(mut self, mode: u32) -> Self {
    self.mode = Some(mode & 0o7777);
    self
  }
  pub fn cleanup(mut self, cleanup: bool) -> Self {
    self.cleanup = cleanup;
    self
  }
  pub fn keep(mut self, keep: bool) -> Self {
    self.cleanup = !keep;
    self
  }
  pub async fn create_in(&self, fs: &Fs, dir: impl Into<PathInput>) -> FsResult<TempFile> {
    fs.temp_file_with(dir, self).await
  }
  pub async fn create_dir_in(&self, fs: &Fs, dir: impl Into<PathInput>) -> FsResult<TempDir> {
    fs.temp_dir_with(dir, self).await
  }
  pub(super) fn validate(&self, parent: &Url) -> FsResult<()> {
    let valid_part = |s: &str| !s.bytes().any(|b| matches!(b, b'/' | b'\\' | 0));
    ensure(valid_part(&self.prefix) && valid_part(&self.suffix), || inv_path(parent, "temp prefix/suffix must not contain path separators or NUL"))?;
    ensure(self.rand_bytes <= MAX_TEMP_RAND_BYTES, || inv_path(parent, format!("temp rand_bytes exceeds maximum of {MAX_TEMP_RAND_BYTES}")))?;
    if self.rand_bytes == 0 {
      let combined_len = self.prefix.len() + self.suffix.len();
      let is_dot = (self.prefix == "." && self.suffix.is_empty())
        || (self.prefix.is_empty() && self.suffix == ".")
        || (self.prefix == ".." && self.suffix.is_empty())
        || (self.prefix.is_empty() && self.suffix == "..")
        || (self.prefix == "." && self.suffix == ".");
      ensure(combined_len > 0 && !is_dot, || inv_path(parent, "temp name must not be empty or a dot segment"))?;
    }
    Ok(())
  }
}

struct TempHandle {
  cleanup_fs: Option<Fs>,
  fs: Fs,
  url: Url,
  armed: bool,
  recursive: bool,
}
impl TempHandle {
  fn cleanup_fs(&self) -> &Fs {
    self.cleanup_fs.as_ref().unwrap_or(&self.fs)
  }
  fn keep(mut self) -> Url {
    self.armed = false;
    self.url.clone()
  }
  async fn close(mut self) -> FsResult<()> {
    self.armed = false;
    self.cleanup_fs().remove_with(&self.url, RemoveOptions { recursive: self.recursive, force: true }).await
  }
  fn fmt_debug(&self, name: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct(name).field("url", &self.url.as_str()).field("armed", &self.armed).finish()
  }
}
impl Drop for TempHandle {
  fn drop(&mut self) {
    if self.armed {
      self.armed = false;
      self.cleanup_fs().remove_best_effort_sync(&self.url, self.recursive);
    }
  }
}

/// Confined RAII temporary directory handle backed by [`Fs`].
///
/// Automatically removes the directory recursively when dropped unless
/// [`keep`](Self::keep) or [`close`](Self::close) is called.
pub struct TempDir(Box<TempHandle>);
impl TempDir {
  pub(super) fn from_created(parent_fs: Fs, url: Url, armed: bool) -> FsResult<Self> {
    let fs = parent_fs.with_intercept(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url.clone()))?;
    Ok(Self(Box::new(TempHandle { cleanup_fs: Some(parent_fs), fs, url, armed, recursive: true })))
  }
  pub async fn new(fs: &Fs, prefix: impl Into<PathInput>) -> FsResult<Self> {
    fs.temp_dir(prefix).await
  }
  pub fn url(&self) -> &Url {
    &self.0.url
  }
  pub fn fs(&self) -> &Fs {
    &self.0.fs
  }
  /// Resolves a relative path strictly inside this temporary directory.
  pub fn resolve(&self, rel: impl Into<PathInput>) -> FsResult<Url> {
    let resolved = resolve_path(rel, Some(&self.0.url))?;
    assert_location(&resolved)?;
    ensure(resolved.as_str().starts_with(self.0.url.as_str()), || fserr(FsErrorCode::InterceptDenied, &resolved, format!("path escapes temporary directory {}", self.0.url)))?;
    Ok(resolved)
  }
  pub fn file(&self, rel: impl Into<PathInput>) -> FsResult<FileRef> {
    Ok(FileRef::new(self.0.fs.clone(), self.resolve(rel)?))
  }
  pub async fn temp_dir(&self, prefix: &str) -> FsResult<TempDir> {
    let target = self.resolve(prefix)?;
    self.0.fs.temp_dir(target).await
  }
  pub async fn temp_dir_with(&self, builder: &TempFileBuilder) -> FsResult<TempDir> {
    self.0.fs.temp_dir_with(&self.0.url, builder).await
  }
  pub async fn temp_file(&self, prefix: &str) -> FsResult<TempFile> {
    let target = self.resolve(prefix)?;
    self.0.fs.temp_file(target).await
  }
  pub async fn temp_file_with(&self, builder: &TempFileBuilder) -> FsResult<TempFile> {
    self.0.fs.temp_file_with(&self.0.url, builder).await
  }
  /// Disarms automatic cleanup and returns the directory URL.
  pub fn keep(self) -> Url {
    self.0.keep()
  }
  /// Explicitly removes the temporary directory and all its contents.
  pub async fn close(self) -> FsResult<()> {
    self.0.close().await
  }
}
impl fmt::Debug for TempDir {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.fmt_debug("TempDir", f)
  }
}

/// Error returned when persisting a [`TempFile`] fails, preserving ownership of
/// the temporary file so callers can inspect, retry, or let it clean up on drop.
#[derive(Debug)]
pub struct PersistError {
  pub error: FsError,
  pub file: TempFile,
}
impl fmt::Display for PersistError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "failed to persist temporary file {}: {}", self.file.url(), self.error)
  }
}
impl std::error::Error for PersistError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    Some(&self.error)
  }
}
impl From<PersistError> for FsError {
  fn from(err: PersistError) -> Self {
    err.error
  }
}

/// Confined RAII temporary file handle backed by [`Fs`].
///
/// Automatically removes the file when dropped unless [`keep`](Self::keep),
/// [`close`](Self::close), [`persist`](Self::persist), or
/// [`persist_noclobber`](Self::persist_noclobber) is called.
pub struct TempFile(Box<TempHandle>);
impl TempFile {
  pub(super) fn from_created(fs: Fs, url: Url, armed: bool) -> Self {
    Self(Box::new(TempHandle { cleanup_fs: None, fs, url, armed, recursive: false }))
  }
  pub async fn new(fs: &Fs, prefix: impl Into<PathInput>) -> FsResult<Self> {
    fs.temp_file(prefix).await
  }
  pub fn url(&self) -> &Url {
    &self.0.url
  }
  pub fn fs(&self) -> &Fs {
    &self.0.fs
  }
  pub fn file(&self) -> FileRef {
    FileRef::new(self.0.fs.clone(), self.0.url.clone())
  }
  pub async fn open(&self, opts: OpenOptions) -> FsResult<OpenedFile> {
    self.0.fs.open(&self.0.url, opts).await
  }
  pub async fn read_bytes(&self) -> FsResult<Vec<u8>> {
    self.0.fs.read_bytes(&self.0.url).await
  }
  pub async fn read_text(&self) -> FsResult<String> {
    self.0.fs.read_text(&self.0.url).await
  }
  pub async fn write(&self, data: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.0.fs.write_file(&self.0.url, data).await
  }
  /// Disarms automatic cleanup and returns the file URL.
  pub fn keep(self) -> Url {
    self.0.keep()
  }
  /// Explicitly removes the temporary file.
  pub async fn close(self) -> FsResult<()> {
    self.0.close().await
  }
  /// Atomically persists the temporary file to `dest`, replacing an existing file.
  ///
  /// On cross-device moves, stages a private sibling file in `dest`'s parent
  /// directory, flushes data with `sync_data`, preserves the file mode, and
  /// commits atomically with `rename`.
  ///
  /// On failure, returns [`PersistError`] containing the error and the armed
  /// [`TempFile`] so the caller can retry or drop it for automatic cleanup.
  pub async fn persist(self, dest: impl Into<PathInput>) -> Result<Url, PersistError> {
    self.persist_inner(dest, false).await
  }
  /// Atomically persists the temporary file to `dest` without overwriting an existing entry.
  ///
  /// On cross-device moves, stages a private sibling file in `dest`'s parent
  /// directory, flushes data with `sync_data`, preserves the file mode, and
  /// publishes atomically via `hard_link`. Fails closed with
  /// [`FsErrorCode::NotSupported`] if the destination filesystem does not
  /// support `hard_link`.
  ///
  /// Fails with [`FsErrorCode::AlreadyExists`] if `dest` already exists. On
  /// failure, returns [`PersistError`] containing the error and the armed
  /// [`TempFile`].
  pub async fn persist_noclobber(self, dest: impl Into<PathInput>) -> Result<Url, PersistError> {
    self.persist_inner(dest, true).await
  }
  async fn persist_inner(mut self, dest: impl Into<PathInput>, noclobber: bool) -> Result<Url, PersistError> {
    let target = match self.0.fs.resolve(dest) {
      Ok(u) => u,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    if target == self.0.url {
      self.0.armed = false;
      return Ok(target);
    }
    let res = if noclobber { self.0.fs.hard_link(&self.0.url, &target).await } else { self.0.fs.rename_same_mount(&self.0.url, &target).await };
    match res {
      Ok(()) => {
        self.0.armed = false;
        if noclobber {
          let _ = self.0.fs.remove_with(&self.0.url, RemoveOptions { recursive: false, force: true }).await;
        }
        self.0.fs.sync_parent_dir_best_effort(&target).await;
        Ok(target)
      }
      Err(err) if err.code == FsErrorCode::CrossesDevices => self.persist_cross_device(target, noclobber).await,
      Err(error) => Err(PersistError { error, file: self }),
    }
  }
  async fn persist_cross_device(mut self, target: Url, noclobber: bool) -> Result<Url, PersistError> {
    let Some((dest_parent, _, trailing)) = crate::path::split_parent_leaf(&target) else {
      return Err(PersistError { error: inv_path(&target, format!("missing parent for {target}")), file: self });
    };
    if trailing {
      return Err(PersistError { error: fserr(FsErrorCode::IsADirectory, &target, "expected file"), file: self });
    }
    let dest_supports_open = match self.0.fs.check_cross_device_persist(&self.0.url, &target, noclobber) {
      Ok(open) => open,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    let src_mode = match self.0.fs.lstat(&self.0.url).await {
      Ok(st) => st.mode.map(|m| m & 0o7777).unwrap_or(0o600),
      Err(e) if e.code == FsErrorCode::NotSupported => 0o600,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    let stage_prefix = match super::join_child_url(&dest_parent, ".cordis-persist-") {
      Ok(u) => u,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    let staged = match self.0.fs.temp_file(stage_prefix).await {
      Ok(file) => file,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    let mut staged_dev_ino = None;
    if let Err(error) = self.copy_and_sync_to_staged(&staged, src_mode, dest_supports_open, &mut staged_dev_ino).await {
      cleanup_staged(staged, staged_dev_ino).await;
      return Err(PersistError { error, file: self });
    }
    let commit = if noclobber { self.0.fs.hard_link(staged.url(), &target).await } else { self.0.fs.rename_same_mount(staged.url(), &target).await };
    match commit {
      Ok(()) => {
        if noclobber {
          cleanup_staged(staged, staged_dev_ino).await;
        } else {
          let _ = staged.keep();
        }
        self.0.armed = false;
        let _ = self.0.fs.remove_with(&self.0.url, RemoveOptions { recursive: false, force: true }).await;
        self.0.fs.sync_parent_dir_best_effort(&target).await;
        Ok(target)
      }
      Err(error) => {
        cleanup_staged(staged, staged_dev_ino).await;
        Err(PersistError { error, file: self })
      }
    }
  }
  async fn copy_and_sync_to_staged(&self, staged: &TempFile, src_mode: u32, dest_supports_open: bool, staged_dev_ino: &mut Option<(u64, u64)>) -> FsResult<()> {
    if !dest_supports_open {
      let rd = self.0.fs.open_read(&self.0.url, None, None)?.await?;
      #[cfg(unix)]
      let mode = Some(src_mode);
      #[cfg(not(unix))]
      let mode = {
        let _ = src_mode;
        None
      };
      self.0.fs.write_file_with(staged.url(), WriteSource::Stream(rd.stream), crate::WriteOptions { mode, sync: true, ..Default::default() }).await?;
      return Ok(());
    }
    let dst = self.0.fs.open(staged.url(), OpenOptions { write: true, truncate: true, ..Default::default() }).await?;
    if let Ok(st) = dst.stat().await
      && let (Some(dev), Some(ino)) = (st.dev, st.ino)
    {
      *staged_dev_ino = Some((dev, ino));
    }
    let res = async {
      let mut rd = self.0.fs.open_read(&self.0.url, None, None)?.await?;
      let mut offset = 0u64;
      while let Some(chunk) = rd.stream.next().await.transpose()? {
        let mut pos = 0usize;
        while pos < chunk.len() {
          let n = dst.write_at(offset, &chunk[pos..]).await?;
          ensure(n > 0, || fserr(FsErrorCode::Unknown, staged.url(), "short write while persisting temporary file"))?;
          pos += n;
          offset += n as u64;
        }
      }
      #[cfg(unix)]
      match dst.set_permissions(src_mode).await {
        Ok(()) => {}
        Err(e) if e.code == FsErrorCode::NotSupported => match self.0.fs.set_permissions(staged.url(), src_mode).await {
          Ok(()) => {}
          Err(e2) if e2.code == FsErrorCode::NotSupported => {}
          Err(e2) => return Err(e2),
        },
        Err(e) => return Err(e),
      }
      #[cfg(not(unix))]
      let _ = src_mode;
      dst.sync_data().await?;
      Ok(())
    }
    .await;
    if let Err(err) = res {
      let _ = dst.close().await;
      return Err(err);
    }
    dst.close().await
  }
}

async fn cleanup_staged(staged: TempFile, expected_dev_ino: Option<(u64, u64)>) {
  #[cfg(unix)]
  if let Some((dev, ino)) = expected_dev_ino
    && let Ok(st) = staged.fs().lstat(staged.url()).await
    && (st.dev != Some(dev) || st.ino != Some(ino))
  {
    let _ = staged.keep();
    return;
  }
  #[cfg(not(unix))]
  let _ = expected_dev_ino;
  let _ = staged.close().await;
}
impl fmt::Debug for TempFile {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.fmt_debug("TempFile", f)
  }
}

pub(super) fn split_temp_prefix(pu: Url) -> FsResult<(Url, String)> {
  if pu.path().ends_with('/') { Ok((pu, String::new())) } else { crate::path::split_parent_leaf(&pu).map(|(p, l, _)| (p, l)).ok_or_else(|| inv_path(&pu, format!("missing parent for {pu}"))) }
}
