use super::{Fs, SliceRange, append_slice, decode_utf8_strip_bom, decoded_leaf, join_child_url};
use crate::{
  BoxFuture, ByteStream, EntryType, FileHandle, FileTimes, FsErrorCode, FsResult, OpenOptions, PathInput, Stats, VersionedText, WriteOptions, WriteResult, collect_stream,
  error::{ensure, fserr, inv_path},
  path::{assert_location, ensure_trailing_slash, is_hierarchical, resolve_path},
};
use cordis_core::{
  FastHasher,
  lock::{read, write},
};
use futures_util::{
  Stream, StreamExt,
  io::{AsyncRead, AsyncSeek, AsyncWrite},
};
use std::{
  fmt,
  hash::Hasher,
  io::{self, IoSlice, IoSliceMut, SeekFrom},
  pin::Pin,
  sync::{Arc, Mutex, PoisonError, RwLock},
  task::{Context, Poll, ready},
};
use url::Url;

struct OpenedFileInner {
  url: Url,
  can_read: bool,
  can_write: bool,
  append: bool,
  handle: RwLock<Option<Arc<dyn FileHandle>>>,
}
impl OpenedFileInner {
  fn active(&self) -> FsResult<Arc<dyn FileHandle>> {
    read(&self.handle).as_ref().map(Arc::clone).ok_or_else(|| inv_path(&self.url, "file handle is closed"))
  }
  fn active_for(&self, allowed: bool, op: &str) -> FsResult<Arc<dyn FileHandle>> {
    let h = self.active()?;
    ensure(allowed, || fserr(FsErrorCode::PermissionDenied, &self.url, format!("file handle not opened for {op}")))?;
    Ok(h)
  }
  fn take_handle(&self) -> Option<Arc<dyn FileHandle>> {
    write(&self.handle).take()
  }
}

enum IoState {
  Idle,
  Read(BoxFuture<'static, FsResult<Vec<u8>>>),
  ReadVectored(BoxFuture<'static, FsResult<Vec<Vec<u8>>>>),
  Write { len: usize, hash: u64, fut: BoxFuture<'static, FsResult<(usize, u64)>> },
  Flush(BoxFuture<'static, FsResult<()>>),
  Close(BoxFuture<'static, FsResult<()>>),
  SeekEnd { delta: i64, fut: BoxFuture<'static, FsResult<Stats>> },
}

pub struct OpenedFile {
  inner: Arc<OpenedFileInner>,
  cursor: u64,
  state: Mutex<IoState>,
  #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
  pending_seek: Option<SeekFrom>,
}
impl Clone for OpenedFile {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
      cursor: self.cursor,
      state: Mutex::new(IoState::Idle),
      #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
      pending_seek: None,
    }
  }
}

fn checked_seek(base: u64, delta: i64) -> io::Result<u64> {
  base.checked_add_signed(delta).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek to a negative or overflowing position"))
}
fn write_slices_hash(bufs: &[IoSlice<'_>]) -> u64 {
  let mut h = FastHasher::default();
  bufs.iter().for_each(|b| h.write(b));
  h.finish()
}
fn scatter_into(bufs: &mut [IoSliceMut<'_>], chunks: Vec<Vec<u8>>) -> usize {
  let (mut total, mut dst_idx, mut dst_off) = (0usize, 0usize, 0usize);
  for src in chunks {
    let mut src_off = 0usize;
    while src_off < src.len() {
      while dst_idx < bufs.len() && dst_off == bufs[dst_idx].len() {
        dst_idx += 1;
        dst_off = 0;
      }
      if dst_idx == bufs.len() {
        return total;
      }
      let dst = &mut bufs[dst_idx][dst_off..];
      let n = (src.len() - src_off).min(dst.len());
      dst[..n].copy_from_slice(&src[src_off..src_off + n]);
      src_off += n;
      dst_off += n;
      total += n;
    }
  }
  total
}

macro_rules! fwd_active {
  ($($name:ident -> $ret:ty;)*) => {
    $(pub async fn $name(&self) -> FsResult<$ret> { self.inner.active()?.$name().await })*
  };
}
impl OpenedFile {
  pub(super) fn new(url: Url, handle: Box<dyn FileHandle>, can_read: bool, can_write: bool, append: bool) -> Self {
    Self {
      inner: Arc::new(OpenedFileInner { url, can_read, can_write, append, handle: RwLock::new(Some(Arc::from(handle))) }),
      cursor: 0,
      state: Mutex::new(IoState::Idle),
      #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
      pending_seek: None,
    }
  }
  pub fn url(&self) -> &Url {
    &self.inner.url
  }
  pub fn is_closed(&self) -> bool {
    read(&self.inner.handle).is_none()
  }
  pub async fn read_at(&self, offset: u64, len: usize) -> FsResult<Vec<u8>> {
    self.inner.active_for(self.inner.can_read, "reading")?.read_at(offset, len).await
  }
  pub async fn read_vectored_at(&self, offset: u64, bufs: &mut [IoSliceMut<'_>]) -> FsResult<usize> {
    let h = self.inner.active_for(self.inner.can_read, "reading")?;
    if bufs.iter().all(|b| b.is_empty()) {
      return Ok(0);
    }
    let lens = bufs.iter().map(|b| b.len()).collect();
    Ok(scatter_into(bufs, h.read_vectored_at(offset, lens).await?))
  }
  pub async fn write_at(&self, offset: u64, data: impl AsRef<[u8]>) -> FsResult<usize> {
    self.inner.active_for(self.inner.can_write, "writing")?.write_at(offset, data.as_ref().to_vec()).await
  }
  pub async fn write_vectored_at(&self, offset: u64, bufs: &[IoSlice<'_>]) -> FsResult<usize> {
    let h = self.inner.active_for(self.inner.can_write, "writing")?;
    let data: Vec<Vec<u8>> = bufs.iter().filter(|b| !b.is_empty()).map(|b| b.to_vec()).collect();
    if data.is_empty() {
      return Ok(0);
    }
    h.write_vectored_at(offset, data).await
  }
  pub async fn truncate(&self, len: u64) -> FsResult<()> {
    self.inner.active_for(self.inner.can_write, "writing")?.truncate(len).await
  }
  pub async fn set_permissions(&self, mode: u32) -> FsResult<()> {
    self.inner.active_for(self.inner.can_write, "writing")?.set_permissions(mode).await
  }
  pub async fn set_times(&self, times: FileTimes) -> FsResult<()> {
    self.inner.active_for(self.inner.can_write, "writing")?.set_times(times).await
  }
  fwd_active! { stat -> Stats; sync_data -> (); sync_all -> (); lock -> (); lock_shared -> (); try_lock -> (); try_lock_shared -> (); unlock -> (); }
  pub async fn close(&self) -> FsResult<()> {
    if let Some(h) = self.inner.take_handle() { h.close().await } else { Ok(()) }
  }
  fn state_mut(&mut self) -> &mut IoState {
    self.state.get_mut().unwrap_or_else(PoisonError::into_inner)
  }
  fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if let IoState::Write { fut, .. } = self.state_mut() {
      let res = ready!(fut.as_mut().poll(cx));
      *self.state_mut() = IoState::Idle;
      self.cursor = res?.1;
    }
    Poll::Ready(Ok(()))
  }
  fn poll_unit(&mut self, cx: &mut Context<'_>, is_close: bool) -> Poll<io::Result<()>> {
    ready!(self.poll_drain_write(cx))?;
    let res = loop {
      match (is_close, self.state_mut()) {
        (false, IoState::Flush(f)) | (true, IoState::Close(f)) => break ready!(f.as_mut().poll(cx)),
        _ => {}
      }
      *self.state_mut() = IoState::Idle;
      let handle = match (is_close, self.inner.active()) {
        (_, Ok(h)) => h,
        (true, Err(_)) => return Poll::Ready(Ok(())),
        (false, Err(e)) => return Poll::Ready(Err(e.into())),
      };
      *self.state_mut() = if is_close { IoState::Close(Box::pin(async move { handle.close().await })) } else { IoState::Flush(Box::pin(async move { handle.sync_data().await })) };
    };
    *self.state_mut() = IoState::Idle;
    if is_close {
      let _ = self.inner.take_handle();
    }
    Poll::Ready(res.map_err(Into::into))
  }
}

macro_rules! fwd_handle {
  ($(fn $name:ident(&self $(, $a:ident: $t:ty)*) -> $ret:ty;)*) => {
    $(fn $name(&self $(, $a: $t)*) -> BoxFuture<'_, FsResult<$ret>> { Box::pin(OpenedFile::$name(self $(, $a)*)) })*
  };
  (active $(fn $name:ident(&self, $flag:ident, $op:literal $(, $a:ident: $t:ty)*) -> $ret:ty;)*) => {
    $(fn $name(&self $(, $a: $t)*) -> BoxFuture<'_, FsResult<$ret>> { Box::pin(async move { self.inner.active_for(self.inner.$flag, $op)?.$name($($a),*).await }) })*
  };
}
impl FileHandle for OpenedFile {
  fwd_handle! {
    fn read_at(&self, offset: u64, len: usize) -> Vec<u8>; fn truncate(&self, len: u64) -> (); fn stat(&self) -> Stats;
    fn set_permissions(&self, mode: u32) -> (); fn set_times(&self, times: FileTimes) -> ();
    fn sync_data(&self) -> (); fn sync_all(&self) -> ();
    fn lock(&self) -> (); fn lock_shared(&self) -> (); fn try_lock(&self) -> (); fn try_lock_shared(&self) -> (); fn unlock(&self) -> (); fn close(&self) -> ();
  }
  fwd_handle! {
    active
    fn read_vectored_at(&self, can_read, "reading", offset: u64, lens: Vec<usize>) -> Vec<Vec<u8>>;
    fn write_at(&self, can_write, "writing", offset: u64, data: Vec<u8>) -> usize;
    fn write_vectored_at(&self, can_write, "writing", offset: u64, bufs: Vec<Vec<u8>>) -> usize;
    fn append_write(&self, can_write, "writing", offset: u64, data: Vec<u8>) -> (usize, u64);
    fn append_write_vectored(&self, can_write, "writing", offset: u64, bufs: Vec<Vec<u8>>) -> (usize, u64);
  }
}
impl OpenedFile {
  fn poll_read_slice(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    ready!(self.poll_drain_write(cx))?;
    let res = loop {
      if let IoState::Read(fut) = self.state_mut() {
        break ready!(fut.as_mut().poll(cx));
      }
      *self.state_mut() = IoState::Idle;
      let handle = self.inner.active_for(self.inner.can_read, "reading")?;
      if buf.is_empty() {
        return Poll::Ready(Ok(0));
      }
      let (offset, len) = (self.cursor, buf.len());
      *self.state_mut() = IoState::Read(Box::pin(async move { handle.read_at(offset, len).await }));
    };
    *self.state_mut() = IoState::Idle;
    let bytes = res?;
    let n = bytes.len().min(buf.len());
    buf[..n].copy_from_slice(&bytes[..n]);
    self.cursor = self.cursor.saturating_add(n as u64);
    Poll::Ready(Ok(n))
  }
  fn poll_write_slice(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.poll_write_inner(
      cx,
      buf.len(),
      || write_slices_hash(&[IoSlice::new(buf)]),
      |handle, append, offset| {
        let data = buf.to_vec();
        Box::pin(async move { if append { handle.append_write(offset, data).await } else { handle.write_at(offset, data).await.map(|n| (n, offset.saturating_add(n as u64))) } })
      },
    )
  }
  fn poll_write_slices(&mut self, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
    let total_len: usize = bufs.iter().map(|b| b.len()).fold(0, usize::saturating_add);
    self.poll_write_inner(
      cx,
      total_len,
      || write_slices_hash(bufs),
      |handle, append, offset| {
        let data: Vec<Vec<u8>> = bufs.iter().filter(|b| !b.is_empty()).map(|b| b.to_vec()).collect();
        Box::pin(async move { if append { handle.append_write_vectored(offset, data).await } else { handle.write_vectored_at(offset, data).await.map(|n| (n, offset.saturating_add(n as u64))) } })
      },
    )
  }
  fn poll_seek_inner(&mut self, cx: &mut Context<'_>, pos: SeekFrom) -> Poll<io::Result<u64>> {
    ready!(self.poll_drain_write(cx))?;
    let next = match pos {
      SeekFrom::Start(offset) => (*self.state_mut() = IoState::Idle, self.inner.active()?, offset).2,
      SeekFrom::Current(delta) => (*self.state_mut() = IoState::Idle, self.inner.active()?, checked_seek(self.cursor, delta)?).2,
      SeekFrom::End(delta) => {
        let res = loop {
          if let IoState::SeekEnd { delta: prev, fut } = self.state_mut()
            && *prev == delta
          {
            break ready!(fut.as_mut().poll(cx));
          }
          *self.state_mut() = IoState::Idle;
          let handle = self.inner.active()?;
          *self.state_mut() = IoState::SeekEnd { delta, fut: Box::pin(async move { handle.stat().await }) };
        };
        *self.state_mut() = IoState::Idle;
        checked_seek(res?.size, delta)?
      }
    };
    self.cursor = next;
    Poll::Ready(Ok(next))
  }
}
impl AsyncRead for OpenedFile {
  fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    self.get_mut().poll_read_slice(cx, buf)
  }
  fn poll_read_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &mut [IoSliceMut<'_>]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    ready!(this.poll_drain_write(cx))?;
    let res = loop {
      if let IoState::ReadVectored(fut) = this.state_mut() {
        break ready!(fut.as_mut().poll(cx));
      }
      *this.state_mut() = IoState::Idle;
      let handle = this.inner.active_for(this.inner.can_read, "reading")?;
      if bufs.iter().all(|b| b.is_empty()) {
        return Poll::Ready(Ok(0));
      }
      let (offset, lens) = (this.cursor, bufs.iter().map(|b| b.len()).collect());
      *this.state_mut() = IoState::ReadVectored(Box::pin(async move { handle.read_vectored_at(offset, lens).await }));
    };
    *this.state_mut() = IoState::Idle;
    let n = scatter_into(bufs, res?);
    this.cursor = this.cursor.saturating_add(n as u64);
    Poll::Ready(Ok(n))
  }
}
impl OpenedFile {
  fn poll_write_inner(
    &mut self, cx: &mut Context<'_>, total_len: usize, hash_fn: impl FnOnce() -> u64, make_fut: impl FnOnce(Arc<dyn FileHandle>, bool, u64) -> BoxFuture<'static, FsResult<(usize, u64)>>,
  ) -> Poll<io::Result<usize>> {
    let (mut buf_hash, mut hash_fn, mut make_fut) = (None, Some(hash_fn), Some(make_fut));
    let res = loop {
      if let IoState::Write { len, hash, fut } = self.state_mut() {
        if total_len > 0 && *len == total_len && *hash == *buf_hash.get_or_insert_with(|| hash_fn.take().unwrap()()) {
          break ready!(fut.as_mut().poll(cx));
        }
        ready!(self.poll_drain_write(cx))?;
      } else {
        *self.state_mut() = IoState::Idle;
      }
      let handle = self.inner.active_for(self.inner.can_write, "writing")?;
      if total_len == 0 {
        return Poll::Ready(Ok(0));
      }
      let hash = *buf_hash.get_or_insert_with(|| hash_fn.take().unwrap()());
      let fut = make_fut.take().unwrap()(handle, self.inner.append, self.cursor);
      *self.state_mut() = IoState::Write { len: total_len, hash, fut };
    };
    *self.state_mut() = IoState::Idle;
    let (n, next_cursor) = res?;
    self.cursor = next_cursor;
    Poll::Ready(Ok(n.min(total_len)))
  }
}
impl AsyncWrite for OpenedFile {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.get_mut().poll_write_slice(cx, buf)
  }
  fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
    self.get_mut().poll_write_slices(cx, bufs)
  }
  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.get_mut().poll_unit(cx, false)
  }
  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.get_mut().poll_unit(cx, true)
  }
}
impl AsyncSeek for OpenedFile {
  fn poll_seek(self: Pin<&mut Self>, cx: &mut Context<'_>, pos: SeekFrom) -> Poll<io::Result<u64>> {
    self.get_mut().poll_seek_inner(cx, pos)
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
impl tokio::io::AsyncRead for OpenedFile {
  fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<io::Result<()>> {
    let n = ready!(self.get_mut().poll_read_slice(cx, buf.initialize_unfilled()))?;
    buf.advance(n);
    Poll::Ready(Ok(()))
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
impl tokio::io::AsyncWrite for OpenedFile {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.get_mut().poll_write_slice(cx, buf)
  }
  fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
    self.get_mut().poll_write_slices(cx, bufs)
  }
  fn is_write_vectored(&self) -> bool {
    true
  }
  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.get_mut().poll_unit(cx, false)
  }
  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.get_mut().poll_unit(cx, true)
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
impl tokio::io::AsyncSeek for OpenedFile {
  fn start_seek(self: Pin<&mut Self>, position: SeekFrom) -> io::Result<()> {
    self.get_mut().pending_seek = Some(position);
    Ok(())
  }
  fn poll_complete(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
    let this = self.get_mut();
    let Some(pos) = this.pending_seek else {
      ready!(this.poll_drain_write(cx))?;
      return Poll::Ready(Ok(this.cursor));
    };
    let res = ready!(this.poll_seek_inner(cx, pos));
    this.pending_seek = None;
    Poll::Ready(res)
  }
}
impl fmt::Debug for OpenedFile {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (i, mut ds) = (&self.inner, f.debug_struct("OpenedFile"));
    ds.field("url", &i.url.as_str()).field("can_read", &i.can_read).field("can_write", &i.can_write);
    ds.field("append", &i.append).field("cursor", &self.cursor).field("closed", &self.is_closed()).finish()
  }
}

pub enum WriteSource {
  Bytes(Vec<u8>),
  Stream(ByteStream),
}
crate::path::impl_from!(WriteSource =>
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
  slices: Option<Vec<SliceRange>>,
}
impl FileRef {
  pub(super) fn new(fs: Fs, url: Url) -> Self {
    Self { fs, url, slices: None }
  }
  pub fn url(&self) -> &Url {
    &self.url
  }
  pub fn name(&self) -> String {
    decoded_leaf(&self.url, true)
  }
  pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
    let next = append_slice(self.slices.as_deref().unwrap_or(&[]), start, end);
    Self { fs: self.fs.clone(), url: self.url.clone(), slices: Some(next) }
  }
  pub fn stream(&self) -> FsResult<ByteStream> {
    self.stream_with(None)
  }
  pub fn stream_with(&self, if_match: Option<String>) -> FsResult<ByteStream> {
    self.fs.read_stream(&self.url, self.slices.clone().unwrap_or_default(), if_match)
  }
  pub async fn bytes(&self) -> FsResult<Vec<u8>> {
    collect_stream(self.stream()?).await
  }
  pub async fn text(&self) -> FsResult<String> {
    Ok(decode_utf8_strip_bom(self.bytes().await?))
  }
  pub async fn text_with_version(&self) -> FsResult<VersionedText> {
    let r = self.fs.open_read(&self.url, self.slices.clone().unwrap_or_default(), None)?.await?;
    Ok(VersionedText { text: decode_utf8_strip_bom(collect_stream(r.stream).await?), version: r.version })
  }
  fn reject_slice(&self, action: &str) -> FsResult<()> {
    ensure(self.slices.is_none(), || inv_path(&self.url, format!("cannot {action} a slice")))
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
    f.debug_struct("FileRef").field("url", &self.url.as_str()).field("slices", &self.slices).finish()
  }
}

#[derive(Clone, Debug)]
pub enum EntryRef {
  File(FileRef),
  Dir(DirRef),
}
impl EntryRef {
  pub fn url(&self) -> &Url {
    match self {
      Self::File(f) => f.url(),
      Self::Dir(d) => d.url(),
    }
  }
  pub fn name(&self) -> String {
    match self {
      Self::File(f) => f.name(),
      Self::Dir(d) => d.name(),
    }
  }
  pub fn as_file(&self) -> Option<&FileRef> {
    match self {
      Self::File(f) => Some(f),
      Self::Dir(_) => None,
    }
  }
  pub fn as_dir(&self) -> Option<&DirRef> {
    match self {
      Self::Dir(d) => Some(d),
      Self::File(_) => None,
    }
  }
}

#[derive(Clone, Debug)]
pub struct DirEntryRef {
  name: String,
  entry_type: EntryType,
  entry_ref: Option<EntryRef>,
}
impl DirEntryRef {
  pub fn name(&self) -> &str {
    &self.name
  }
  pub fn entry_type(&self) -> EntryType {
    self.entry_type
  }
  pub fn entry_ref(&self) -> Option<&EntryRef> {
    self.entry_ref.as_ref()
  }
  pub fn file(&self) -> Option<&FileRef> {
    self.entry_ref.as_ref().and_then(EntryRef::as_file)
  }
  pub fn dir(&self) -> Option<&DirRef> {
    self.entry_ref.as_ref().and_then(EntryRef::as_dir)
  }
}

pub type DirEntryRefStream = Pin<Box<dyn Stream<Item = FsResult<DirEntryRef>> + Send>>;

#[derive(Clone)]
pub struct DirRef {
  fs: Fs,
  url: Url,
}
impl DirRef {
  pub(super) fn new(fs: Fs, url: Url) -> Self {
    Self { fs, url }
  }
  pub fn url(&self) -> &Url {
    &self.url
  }
  pub fn name(&self) -> String {
    decoded_leaf(&self.url, true)
  }
  fn resolve_child(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let u = resolve_path(p, Some(&self.url))?;
    assert_location(&u).map(|()| u)
  }
  pub fn file(&self, p: impl Into<PathInput>) -> FsResult<FileRef> {
    Ok(FileRef::new(self.fs.clone(), self.resolve_child(p)?))
  }
  pub fn dir(&self, p: impl Into<PathInput>) -> FsResult<DirRef> {
    let mut u = self.resolve_child(p)?;
    ensure(is_hierarchical(&u), || inv_path(&u, format!("non-hierarchical {u}")))?;
    ensure_trailing_slash(&mut u);
    Ok(DirRef::new(self.fs.clone(), u))
  }
  fn build_entry(fs: &Fs, dir_url: &Url, name: String, entry_type: EntryType) -> FsResult<DirEntryRef> {
    let entry_ref = match entry_type {
      EntryType::File => Some(EntryRef::File(FileRef::new(fs.clone(), join_child_url(dir_url, &name)?))),
      EntryType::Directory => {
        let mut child = join_child_url(dir_url, &name)?;
        ensure_trailing_slash(&mut child);
        Some(EntryRef::Dir(DirRef::new(fs.clone(), child)))
      }
      EntryType::Symlink | EntryType::Other => None,
    };
    Ok(DirEntryRef { name, entry_type, entry_ref })
  }
  pub async fn list(&self) -> FsResult<Vec<DirEntryRef>> {
    let entries = self.fs.readdir(&self.url).await?;
    entries.into_iter().map(|e| Self::build_entry(&self.fs, &self.url, e.name(), e.entry_type())).collect()
  }
  pub async fn list_stream(&self) -> FsResult<DirEntryRefStream> {
    let stream = self.fs.readdir_stream(&self.url).await?;
    let (fs, dir_url) = (self.fs.clone(), self.url.clone());
    Ok(Box::pin(stream.map(move |res| res.and_then(|e| Self::build_entry(&fs, &dir_url, e.name, e.entry_type)))))
  }
}
impl fmt::Debug for DirRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DirRef").field("url", &self.url.as_str()).finish()
  }
}
