use super::{Fs, decode_utf8_strip_bom};
use crate::{
  ByteStream, FsResult, VersionedText, WriteOptions, WriteResult, collect_stream,
  error::{ensure, inv_path},
  path::{decoded_leaf, impl_from},
};
use std::fmt;
use url::Url;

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
}
impl fmt::Debug for FileRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("FileRef").field("url", &self.url.as_str()).field("range", &self.range).finish()
  }
}
