use super::{FileRef, Fs, OpenedFile, WriteSource};
use crate::{
  FsErrorCode, FsIntercept, FsPermissionSet, FsResult, OpenOptions, PathInput, RemoveOptions, WriteResult,
  error::{ensure, fserr, inv_path},
  path::{assert_location, resolve_path},
};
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
pub struct TempDir(TempHandle);
impl TempDir {
  pub(super) fn from_created(parent_fs: Fs, url: Url) -> FsResult<Self> {
    let fs = parent_fs.with_intercept(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url.clone()))?;
    Ok(Self(TempHandle { cleanup_fs: Some(parent_fs), fs, url, armed: true, recursive: true }))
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

/// Confined RAII temporary file handle backed by [`Fs`].
///
/// Automatically removes the file when dropped unless [`keep`](Self::keep) or
/// [`close`](Self::close) is called.
pub struct TempFile(TempHandle);
impl TempFile {
  pub(super) fn from_created(fs: Fs, url: Url) -> Self {
    Self(TempHandle { cleanup_fs: None, fs, url, armed: true, recursive: false })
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
}
impl fmt::Debug for TempFile {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.fmt_debug("TempFile", f)
  }
}

pub(super) fn split_temp_prefix(pu: Url) -> FsResult<(Url, String)> {
  if pu.path().ends_with('/') { Ok((pu, String::new())) } else { crate::path::split_parent_leaf(&pu).map(|(p, l, _)| (p, l)).ok_or_else(|| inv_path(&pu, format!("missing parent for {pu}"))) }
}
