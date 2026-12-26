use super::{Fs, decode_utf8_strip_bom};
use crate::{
  BoxFuture, ByteStream, FileHandle, FsErrorCode, FsResult, OpenOptions, Stats, VersionedText, WriteOptions, WriteResult, collect_stream,
  error::{ensure, fserr, inv_path},
  path::{decoded_leaf, impl_from},
};
use cordis_core::lock::{read, write};
use std::{
  fmt,
  sync::{Arc, RwLock},
};
use url::Url;

struct OpenedFileInner {
  url: Url,
  can_read: bool,
  can_write: bool,
  handle: RwLock<Option<Arc<dyn FileHandle>>>,
}

#[derive(Clone)]
pub struct OpenedFile {
  inner: Arc<OpenedFileInner>,
}
impl OpenedFile {
  pub(super) fn new(url: Url, handle: Box<dyn FileHandle>, can_read: bool, can_write: bool) -> Self {
    Self { inner: Arc::new(OpenedFileInner { url, can_read, can_write, handle: RwLock::new(Some(Arc::from(handle))) }) }
  }
  pub fn url(&self) -> &Url {
    &self.inner.url
  }
  pub fn is_closed(&self) -> bool {
    read(&self.inner.handle).is_none()
  }
  fn active(&self) -> FsResult<Arc<dyn FileHandle>> {
    read(&self.inner.handle).as_ref().map(Arc::clone).ok_or_else(|| inv_path(&self.inner.url, "file handle is closed"))
  }
  fn active_for(&self, allowed: bool, op: &str) -> FsResult<Arc<dyn FileHandle>> {
    let h = self.active()?;
    ensure(allowed, || fserr(FsErrorCode::PermissionDenied, &self.inner.url, format!("file handle not opened for {op}")))?;
    Ok(h)
  }
  pub async fn read_at(&self, offset: u64, len: usize) -> FsResult<Vec<u8>> {
    self.active_for(self.inner.can_read, "reading")?.read_at(offset, len).await
  }
  pub async fn write_at(&self, offset: u64, data: impl AsRef<[u8]>) -> FsResult<usize> {
    self.active_for(self.inner.can_write, "writing")?.write_at(offset, data.as_ref().to_vec()).await
  }
  pub async fn truncate(&self, len: u64) -> FsResult<()> {
    self.active_for(self.inner.can_write, "writing")?.truncate(len).await
  }
  pub async fn stat(&self) -> FsResult<Stats> {
    self.active()?.stat().await
  }
  pub async fn sync_data(&self) -> FsResult<()> {
    self.active()?.sync_data().await
  }
  pub async fn sync_all(&self) -> FsResult<()> {
    self.active()?.sync_all().await
  }
  pub async fn lock(&self) -> FsResult<()> {
    self.active()?.lock().await
  }
  pub async fn lock_shared(&self) -> FsResult<()> {
    self.active()?.lock_shared().await
  }
  pub async fn try_lock(&self) -> FsResult<()> {
    self.active()?.try_lock().await
  }
  pub async fn try_lock_shared(&self) -> FsResult<()> {
    self.active()?.try_lock_shared().await
  }
  pub async fn unlock(&self) -> FsResult<()> {
    self.active()?.unlock().await
  }
  pub async fn close(&self) -> FsResult<()> {
    let h = write(&self.inner.handle).take();
    if let Some(h) = h {
      h.close().await?;
    }
    Ok(())
  }
}
macro_rules! fwd_handle {
  ($(fn $name:ident(&self $(, $a:ident: $t:ty)*) -> $ret:ty;)*) => {
    $(fn $name(&self $(, $a: $t)*) -> BoxFuture<'_, FsResult<$ret>> { Box::pin(OpenedFile::$name(self $(, $a)*)) })*
  };
}
impl FileHandle for OpenedFile {
  fwd_handle! {
    fn read_at(&self, offset: u64, len: usize) -> Vec<u8>;
    fn truncate(&self, len: u64) -> ();
    fn stat(&self) -> Stats;
    fn sync_data(&self) -> ();
    fn sync_all(&self) -> ();
    fn lock(&self) -> ();
    fn lock_shared(&self) -> ();
    fn try_lock(&self) -> ();
    fn try_lock_shared(&self) -> ();
    fn unlock(&self) -> ();
    fn close(&self) -> ();
  }
  fn write_at(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
    Box::pin(async move { self.active_for(self.inner.can_write, "writing")?.write_at(offset, data).await })
  }
}
impl fmt::Debug for OpenedFile {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("OpenedFile").field("url", &self.inner.url.as_str()).field("can_read", &self.inner.can_read).field("can_write", &self.inner.can_write).field("closed", &self.is_closed()).finish()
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
  pub(super) fn new(fs: Fs, url: Url) -> Self {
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
    self.fs.write_source(self.url.clone(), data.into(), opts).await
  }
  pub async fn open(&self, opts: OpenOptions) -> FsResult<OpenedFile> {
    self.reject_slice("open")?;
    self.fs.open(&self.url, opts).await
  }
}
impl fmt::Debug for FileRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("FileRef").field("url", &self.url.as_str()).field("range", &self.range).finish()
  }
}
