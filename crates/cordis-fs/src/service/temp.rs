use super::{FileRef, Fs, OpenedFile, WriteSource};
use crate::{
  FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsResult, OpenOptions, PathInput, RemoveOptions, WriteResult,
  error::{ensure, fserr, inv_path},
  path::{assert_location, resolve_path},
};
use futures_util::StreamExt;
use std::fmt;
use url::Url;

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
  pub(super) fn from_created(parent_fs: Fs, url: Url) -> FsResult<Self> {
    let fs = parent_fs.with_intercept(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url.clone()))?;
    Ok(Self(Box::new(TempHandle { cleanup_fs: Some(parent_fs), fs, url, armed: true, recursive: true })))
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
  pub async fn temp_file(&self, prefix: &str) -> FsResult<TempFile> {
    let target = self.resolve(prefix)?;
    self.0.fs.temp_file(target).await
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
  pub(super) fn from_created(fs: Fs, url: Url) -> Self {
    Self(Box::new(TempHandle { cleanup_fs: None, fs, url, armed: true, recursive: false }))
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
  /// On failure, returns [`PersistError`] containing the error and the armed
  /// [`TempFile`] so the caller can retry or drop it for automatic cleanup.
  pub async fn persist(mut self, dest: impl Into<PathInput>) -> Result<Url, PersistError> {
    let target = match self.0.fs.resolve(dest) {
      Ok(u) => u,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    if target == self.0.url {
      self.0.armed = false;
      return Ok(target);
    }
    match self.0.fs.rename(&self.0.url, &target).await {
      Ok(()) => {
        self.0.armed = false;
        Ok(target)
      }
      Err(error) => Err(PersistError { error, file: self }),
    }
  }
  /// Atomically persists the temporary file to `dest` without overwriting an existing entry.
  ///
  /// Fails with [`FsErrorCode::AlreadyExists`] if `dest` already exists. On
  /// failure, returns [`PersistError`] containing the error and the armed
  /// [`TempFile`].
  pub async fn persist_noclobber(mut self, dest: impl Into<PathInput>) -> Result<Url, PersistError> {
    let target = match self.0.fs.resolve(dest) {
      Ok(u) => u,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    if target == self.0.url {
      self.0.armed = false;
      return Ok(target);
    }
    match self.0.fs.hard_link(&self.0.url, &target).await {
      Ok(()) => {
        self.0.armed = false;
        let _ = self.0.fs.remove_with(&self.0.url, RemoveOptions { recursive: false, force: true }).await;
        Ok(target)
      }
      Err(err) if matches!(err.code, FsErrorCode::NotSupported | FsErrorCode::CrossesDevices) => self.persist_noclobber_fallback(target).await,
      Err(error) => Err(PersistError { error, file: self }),
    }
  }
  async fn persist_noclobber_fallback(mut self, target: Url) -> Result<Url, PersistError> {
    let dst = match self.0.fs.open(&target, OpenOptions { write: true, create_new: true, ..Default::default() }).await {
      Ok(file) => file,
      Err(error) => return Err(PersistError { error, file: self }),
    };
    if let Err(error) = self.copy_staged_to(&dst, &target).await {
      let _ = dst.close().await;
      let _ = self.0.fs.remove_with(&target, RemoveOptions { recursive: false, force: true }).await;
      return Err(PersistError { error, file: self });
    }
    self.0.armed = false;
    let _ = self.0.fs.remove_with(&self.0.url, RemoveOptions { recursive: false, force: true }).await;
    Ok(target)
  }
  async fn copy_staged_to(&self, dst: &OpenedFile, target: &Url) -> FsResult<()> {
    let mut rd = self.0.fs.open_read(&self.0.url, None, None)?.await?;
    let mut offset = 0u64;
    while let Some(chunk) = rd.stream.next().await.transpose()? {
      let mut pos = 0usize;
      while pos < chunk.len() {
        let n = dst.write_at(offset, &chunk[pos..]).await?;
        ensure(n > 0, || fserr(FsErrorCode::Unknown, target, "short write while persisting temporary file"))?;
        pos += n;
        offset += n as u64;
      }
    }
    dst.close().await
  }
}
impl fmt::Debug for TempFile {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.fmt_debug("TempFile", f)
  }
}

pub(super) fn split_temp_prefix(pu: Url) -> FsResult<(Url, String)> {
  if pu.path().ends_with('/') { Ok((pu, String::new())) } else { crate::path::split_parent_leaf(&pu).map(|(p, l, _)| (p, l)).ok_or_else(|| inv_path(&pu, format!("missing parent for {pu}"))) }
}
