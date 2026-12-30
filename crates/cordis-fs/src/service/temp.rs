use super::{FileRef, Fs, OpenedFile, WriteSource};
use crate::{
  FsErrorCode, FsIntercept, FsPermissionSet, FsResult, OpenOptions, PathInput, RemoveOptions, WriteResult,
  error::{ensure, fserr, inv_path},
  path::{assert_location, resolve_path},
};
use std::fmt;
use url::Url;

/// Confined RAII temporary directory handle backed by [`Fs`].
///
/// Automatically removes the directory recursively when dropped unless
/// [`keep`](Self::keep) or [`close`](Self::close) is called.
pub struct TempDir {
  parent_fs: Fs,
  fs: Fs,
  url: Url,
  armed: bool,
}
impl TempDir {
  pub(super) fn from_created(parent_fs: Fs, url: Url) -> FsResult<Self> {
    let fs = parent_fs.with_intercept(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url.clone()))?;
    Ok(Self { parent_fs, fs, url, armed: true })
  }
  pub async fn new(fs: &Fs, prefix: impl Into<PathInput>) -> FsResult<Self> {
    fs.temp_dir(prefix).await
  }
  pub fn url(&self) -> &Url {
    &self.url
  }
  pub fn fs(&self) -> &Fs {
    &self.fs
  }
  /// Resolves a relative path strictly inside this temporary directory.
  pub fn resolve(&self, rel: impl Into<PathInput>) -> FsResult<Url> {
    let resolved = resolve_path(rel, Some(&self.url))?;
    assert_location(&resolved)?;
    ensure(resolved.as_str().starts_with(self.url.as_str()), || fserr(FsErrorCode::InterceptDenied, &resolved, format!("path escapes temporary directory {}", self.url)))?;
    Ok(resolved)
  }
  pub fn file(&self, rel: impl Into<PathInput>) -> FsResult<FileRef> {
    Ok(FileRef::new(self.fs.clone(), self.resolve(rel)?))
  }
  pub async fn temp_dir(&self, prefix: &str) -> FsResult<TempDir> {
    let target = self.resolve(prefix)?;
    self.fs.temp_dir(target).await
  }
  pub async fn temp_file(&self, prefix: &str) -> FsResult<TempFile> {
    let target = self.resolve(prefix)?;
    self.fs.temp_file(target).await
  }
  /// Disarms automatic cleanup and returns the directory URL.
  pub fn keep(mut self) -> Url {
    self.armed = false;
    self.url.clone()
  }
  /// Explicitly removes the temporary directory and all its contents.
  pub async fn close(mut self) -> FsResult<()> {
    self.armed = false;
    self.parent_fs.remove_with(&self.url, RemoveOptions { recursive: true, force: true }).await
  }
}
impl Drop for TempDir {
  fn drop(&mut self) {
    if self.armed {
      self.armed = false;
      self.parent_fs.remove_best_effort_sync(&self.url, true);
    }
  }
}
impl fmt::Debug for TempDir {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TempDir").field("url", &self.url.as_str()).field("armed", &self.armed).finish()
  }
}

/// Confined RAII temporary file handle backed by [`Fs`].
///
/// Automatically removes the file when dropped unless [`keep`](Self::keep) or
/// [`close`](Self::close) is called.
pub struct TempFile {
  fs: Fs,
  url: Url,
  armed: bool,
}
impl TempFile {
  pub(super) fn from_created(fs: Fs, url: Url) -> Self {
    Self { fs, url, armed: true }
  }
  pub async fn new(fs: &Fs, prefix: impl Into<PathInput>) -> FsResult<Self> {
    fs.temp_file(prefix).await
  }
  pub fn url(&self) -> &Url {
    &self.url
  }
  pub fn fs(&self) -> &Fs {
    &self.fs
  }
  pub fn file(&self) -> FileRef {
    FileRef::new(self.fs.clone(), self.url.clone())
  }
  pub async fn open(&self, opts: OpenOptions) -> FsResult<OpenedFile> {
    self.fs.open(&self.url, opts).await
  }
  pub async fn read_bytes(&self) -> FsResult<Vec<u8>> {
    self.fs.read_bytes(&self.url).await
  }
  pub async fn read_text(&self) -> FsResult<String> {
    self.fs.read_text(&self.url).await
  }
  pub async fn write(&self, data: impl Into<WriteSource>) -> FsResult<WriteResult> {
    self.fs.write_file(&self.url, data).await
  }
  /// Disarms automatic cleanup and returns the file URL.
  pub fn keep(mut self) -> Url {
    self.armed = false;
    self.url.clone()
  }
  /// Explicitly removes the temporary file.
  pub async fn close(mut self) -> FsResult<()> {
    self.armed = false;
    self.fs.remove_with(&self.url, RemoveOptions { recursive: false, force: true }).await
  }
}
impl Drop for TempFile {
  fn drop(&mut self) {
    if self.armed {
      self.armed = false;
      self.fs.remove_best_effort_sync(&self.url, false);
    }
  }
}
impl fmt::Debug for TempFile {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TempFile").field("url", &self.url.as_str()).field("armed", &self.armed).finish()
  }
}

pub(super) fn split_temp_prefix(pu: Url) -> FsResult<(Url, String)> {
  if pu.path().ends_with('/') { Ok((pu, String::new())) } else { crate::path::split_parent_leaf(&pu).map(|(p, l, _)| (p, l)).ok_or_else(|| inv_path(&pu, format!("missing parent for {pu}"))) }
}
