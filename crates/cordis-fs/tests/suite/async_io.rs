#[cfg(any(feature = "memory", feature = "local"))]
use cordis_fs::{Fs, OpenOptions};
use cordis_fs::{FsError, FsErrorCode};
use futures_util::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
#[cfg(any(feature = "memory", feature = "local"))]
use futures_util::{
  StreamExt,
  io::{AsyncBufReadExt, BufReader, BufWriter, copy},
};
use std::io::{ErrorKind, SeekFrom};
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
use std::sync::Arc;

mod mock_io {
  use cordis_fs::{BoxFuture, Capabilities, EntryType, FileHandle, Fs, FsError, FsErrorCode, FsProvider, FsResult, OpContext, OpenOptions, OpenedFile, Stats, SupportedOps};
  use std::{
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
  };
  use tokio::sync::Notify;
  use url::Url;

  pub(super) struct MockFileState {
    pub data: Mutex<Vec<u8>>,
    pub events: Mutex<Vec<&'static str>>,
    pub gate: Notify,
    pub write_released: AtomicBool,
    pub read_released: AtomicBool,
    pub close_released: AtomicBool,
    pub fail_next_write: AtomicBool,
    pub stat_calls: AtomicUsize,
    pub write_calls: AtomicUsize,
    pub append_mode: bool,
    pub record_vec_prefix: bool,
  }

  impl MockFileState {
    pub(super) fn new() -> Arc<Self> {
      Arc::new(Self {
        data: Mutex::new(Vec::new()),
        events: Mutex::new(Vec::new()),
        gate: Notify::new(),
        write_released: AtomicBool::new(true),
        read_released: AtomicBool::new(true),
        close_released: AtomicBool::new(true),
        fail_next_write: AtomicBool::new(false),
        stat_calls: AtomicUsize::new(0),
        write_calls: AtomicUsize::new(0),
        append_mode: false,
        record_vec_prefix: false,
      })
    }
    pub(super) fn with_write_gate() -> Arc<Self> {
      let st = Self::new();
      st.write_released.store(false, Ordering::SeqCst);
      st
    }
    pub(super) fn with_vec_write_gate() -> Arc<Self> {
      Arc::new(Self { write_released: AtomicBool::new(false), record_vec_prefix: true, ..Arc::try_unwrap(Self::new()).ok().unwrap() })
    }
    pub(super) fn with_close_gate() -> Arc<Self> {
      let st = Self::new();
      st.close_released.store(false, Ordering::SeqCst);
      st
    }
    pub(super) fn with_read_gate(data: &[u8]) -> Arc<Self> {
      let st = Self::new();
      *st.data.lock().unwrap() = data.to_vec();
      st.read_released.store(false, Ordering::SeqCst);
      st
    }
    pub(super) fn with_append_counting() -> Arc<Self> {
      Arc::new(Self { append_mode: true, ..Arc::try_unwrap(Self::new()).ok().unwrap() })
    }
    pub(super) fn release_write(&self) {
      self.write_released.store(true, Ordering::SeqCst);
      self.gate.notify_waiters();
    }
    pub(super) fn release_read(&self) {
      self.read_released.store(true, Ordering::SeqCst);
      self.gate.notify_waiters();
    }
    pub(super) fn release_close(&self) {
      self.close_released.store(true, Ordering::SeqCst);
      self.gate.notify_waiters();
    }
  }

  fn mock_stats(size: u64) -> Stats {
    Stats { entry_type: EntryType::File, size, mtime_ms: 0, atime_ms: None, birthtime_ms: None, mode: None, version: None, dev: None, ino: None }
  }

  fn write_into(st: &MockFileState, offset: u64, bytes: &[u8]) {
    let mut data = st.data.lock().unwrap();
    if st.append_mode {
      data.extend_from_slice(bytes);
    } else {
      let end = offset as usize + bytes.len();
      if end > data.len() {
        data.resize(end, 0);
      }
      data[offset as usize..end].copy_from_slice(bytes);
    }
  }

  struct MockHandle(Arc<MockFileState>);
  impl FileHandle for MockHandle {
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
      let st = Arc::clone(&self.0);
      Box::pin(async move {
        st.events.lock().unwrap().push("read");
        let data = st.data.lock().unwrap();
        let start = (offset as usize).min(data.len());
        let end = start.saturating_add(len).min(data.len());
        Ok(data[start..end].to_vec())
      })
    }
    fn read_vectored_at(&self, offset: u64, lens: Vec<usize>) -> BoxFuture<'_, FsResult<Vec<Vec<u8>>>> {
      let st = Arc::clone(&self.0);
      Box::pin(async move {
        while !st.read_released.load(Ordering::SeqCst) {
          st.gate.notified().await;
        }
        let data = st.data.lock().unwrap();
        let mut pos = (offset as usize).min(data.len());
        let mut chunks = Vec::with_capacity(lens.len());
        for len in lens {
          let end = pos.saturating_add(len).min(data.len());
          chunks.push(data[pos..end].to_vec());
          pos = end;
        }
        Ok(chunks)
      })
    }
    fn write_at(&self, offset: u64, buf: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
      let st = Arc::clone(&self.0);
      Box::pin(async move {
        st.write_calls.fetch_add(1, Ordering::SeqCst);
        st.events.lock().unwrap().push(if st.record_vec_prefix { "vec_write_start" } else { "write_start" });
        while !st.write_released.load(Ordering::SeqCst) {
          st.gate.notified().await;
        }
        if st.fail_next_write.swap(false, Ordering::SeqCst) {
          st.events.lock().unwrap().push(if st.record_vec_prefix { "vec_write_err" } else { "write_err" });
          return Err(FsError::new(FsErrorCode::PermissionDenied, None, "injected write error"));
        }
        write_into(&st, offset, &buf);
        st.events.lock().unwrap().push(if st.record_vec_prefix { "vec_write_end" } else { "write_end" });
        Ok(buf.len())
      })
    }
    fn write_vectored_at(&self, offset: u64, bufs: Vec<Vec<u8>>) -> BoxFuture<'_, FsResult<usize>> {
      let flat: Vec<u8> = bufs.into_iter().flatten().collect();
      self.write_at(offset, flat)
    }
    fn truncate(&self, len: u64) -> BoxFuture<'_, FsResult<()>> {
      self.0.data.lock().unwrap().resize(len as usize, 0);
      Box::pin(std::future::ready(Ok(())))
    }
    fn stat(&self) -> BoxFuture<'_, FsResult<Stats>> {
      let st = Arc::clone(&self.0);
      Box::pin(async move {
        st.stat_calls.fetch_add(1, Ordering::SeqCst);
        st.events.lock().unwrap().push("stat");
        Ok(mock_stats(st.data.lock().unwrap().len() as u64))
      })
    }
    fn sync_data(&self) -> BoxFuture<'_, FsResult<()>> {
      let st = Arc::clone(&self.0);
      Box::pin(async move {
        st.events.lock().unwrap().push("flush");
        Ok(())
      })
    }
    fn sync_all(&self) -> BoxFuture<'_, FsResult<()>> {
      self.sync_data()
    }
    fn close(&self) -> BoxFuture<'_, FsResult<()>> {
      let st = Arc::clone(&self.0);
      Box::pin(async move {
        while !st.close_released.load(Ordering::SeqCst) {
          st.gate.notified().await;
        }
        st.events.lock().unwrap().push("close");
        Ok(())
      })
    }
  }

  /// Minimal handle that intentionally does NOT override read_vectored_at/write_vectored_at
  /// to exercise the default FileHandle trait fallbacks.
  struct FallbackHandle(Arc<Mutex<Vec<u8>>>);
  impl FileHandle for FallbackHandle {
    fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
      let data = self.0.lock().unwrap();
      let start = (offset as usize).min(data.len());
      let end = start.saturating_add(len).min(data.len());
      Box::pin(std::future::ready(Ok(data[start..end].to_vec())))
    }
    fn write_at(&self, offset: u64, buf: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
      let mut data = self.0.lock().unwrap();
      let end = offset as usize + buf.len();
      if end > data.len() {
        data.resize(end, 0);
      }
      data[offset as usize..end].copy_from_slice(&buf);
      Box::pin(std::future::ready(Ok(buf.len())))
    }
    fn truncate(&self, len: u64) -> BoxFuture<'_, FsResult<()>> {
      self.0.lock().unwrap().resize(len as usize, 0);
      Box::pin(std::future::ready(Ok(())))
    }
    fn stat(&self) -> BoxFuture<'_, FsResult<Stats>> {
      Box::pin(std::future::ready(Ok(mock_stats(self.0.lock().unwrap().len() as u64))))
    }
    fn sync_data(&self) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(std::future::ready(Ok(())))
    }
    fn sync_all(&self) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(std::future::ready(Ok(())))
    }
    fn close(&self) -> BoxFuture<'_, FsResult<()>> {
      Box::pin(std::future::ready(Ok(())))
    }
  }

  struct MockProvider<F>(F);
  impl<F: Fn() -> Box<dyn FileHandle> + Send + Sync + 'static> FsProvider for MockProvider<F> {
    fn capabilities(&self) -> Capabilities {
      Capabilities { append: true, ..Capabilities::default() }
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { open: true, ..SupportedOps::default() }
    }
    fn open(&self, _u: Url, _o: OpenOptions, _c: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
      Box::pin(std::future::ready(Ok((self.0)())))
    }
  }

  pub(super) async fn open_mock(scheme: &str, st: Arc<MockFileState>, opts: OpenOptions) -> (OpenedFile, Arc<MockFileState>) {
    let fs = Fs::new();
    let s = Arc::clone(&st);
    let _g = fs.mount(scheme, Arc::new(MockProvider(move || Box::new(MockHandle(Arc::clone(&s))) as Box<dyn FileHandle>))).unwrap();
    let file = fs.open(format!("{scheme}///f"), opts).await.unwrap();
    (file, st)
  }

  pub(super) async fn open_fallback(opts: OpenOptions) -> OpenedFile {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let fs = Fs::new();
    let _g = fs.mount("simple:", Arc::new(MockProvider(move || Box::new(FallbackHandle(Arc::clone(&buf))) as Box<dyn FileHandle>))).unwrap();
    fs.open("simple:///f", opts).await.unwrap()
  }

  pub(super) fn poll_once_pending<T>(f: impl FnOnce(&mut Context<'_>) -> Poll<T>) {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(f(&mut cx), Poll::Pending), "expected Poll::Pending");
  }
}

#[cfg(any(feature = "memory", feature = "local"))]
fn assert_io_err(err: &std::io::Error, kind: ErrorKind, code: FsErrorCode) {
  assert_eq!(err.kind(), kind, "unexpected io::ErrorKind: {err:?}");
  let inner = err.get_ref().and_then(|e| e.downcast_ref::<FsError>()).expect("expected inner FsError payload");
  assert_eq!(inner.code, code, "unexpected inner FsErrorCode: {inner:?}");
}

#[cfg(any(feature = "memory", feature = "local"))]
async fn assert_opened_file_async_io(fs: &Fs, base: &str) {
  let rw = format!("{base}rw.txt");
  let mut f = fs.open(rw.as_str(), OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();

  // Sequential AsyncWriteExt + AsyncSeekExt + AsyncReadExt.
  f.write_all(b"hello ").await.unwrap();
  f.write_all(b"world").await.unwrap();
  f.flush().await.unwrap();
  assert_eq!(f.stream_position().await.unwrap(), 11);

  assert_eq!(f.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  let mut text = String::new();
  f.read_to_string(&mut text).await.unwrap();
  assert_eq!(text, "hello world");
  assert_eq!(f.stream_position().await.unwrap(), 11);

  // Seek Start / Current / End and overwrite middle bytes.
  assert_eq!(f.seek(SeekFrom::Start(6)).await.unwrap(), 6);
  f.write_all(b"rust!").await.unwrap();
  assert_eq!(f.seek(SeekFrom::Current(-5)).await.unwrap(), 6);
  let mut tail = [0u8; 5];
  f.read_exact(&mut tail).await.unwrap();
  assert_eq!(&tail, b"rust!");

  assert_eq!(f.seek(SeekFrom::End(-5)).await.unwrap(), 6);
  let mut end_buf = Vec::new();
  f.read_to_end(&mut end_buf).await.unwrap();
  assert_eq!(end_buf, b"rust!");
  assert_eq!(f.seek(SeekFrom::End(0)).await.unwrap(), 11);

  // Seek past EOF: reading returns 0, writing zero-fills gap.
  assert_eq!(f.seek(SeekFrom::End(3)).await.unwrap(), 14);
  let mut eof_probe = [0u8; 4];
  assert_eq!(f.read(&mut eof_probe).await.unwrap(), 0);
  f.write_all(b"Z").await.unwrap();
  assert_eq!(f.stream_position().await.unwrap(), 15);
  assert_eq!(f.read_at(11, 4).await.unwrap(), b"\0\0\0Z");

  // Negative and overflowing seeks return InvalidInput without corrupting cursor.
  assert_eq!(f.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  assert_eq!(f.seek(SeekFrom::Current(-1)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.stream_position().await.unwrap(), 0);
  assert_eq!(f.seek(SeekFrom::Current(i64::MIN)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.seek(SeekFrom::End(-100)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.stream_position().await.unwrap(), 0);
  assert_eq!(f.seek(SeekFrom::Start(u64::MAX)).await.unwrap(), u64::MAX);
  assert_eq!(f.seek(SeekFrom::Current(1)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.stream_position().await.unwrap(), u64::MAX);

  // Clone preserves cursor independently while sharing the underlying handle.
  assert_eq!(f.seek(SeekFrom::Start(6)).await.unwrap(), 6);
  let mut cloned = f.clone();
  assert_eq!(cloned.stream_position().await.unwrap(), 6);
  let mut part = [0u8; 4];
  cloned.read_exact(&mut part).await.unwrap();
  assert_eq!(&part, b"rust");
  assert_eq!(cloned.stream_position().await.unwrap(), 10);
  assert_eq!(f.stream_position().await.unwrap(), 6);

  // AsyncWriteExt::close closes shared handle and is idempotent; subsequent ops fail cleanly.
  f.close().await.unwrap();
  assert!(f.is_closed());
  assert!(cloned.is_closed());
  f.close().await.unwrap();
  assert_io_err(&f.read(&mut [0u8; 1]).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.write(b"x").await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.flush().await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.seek(SeekFrom::Start(0)).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.seek(SeekFrom::Current(0)).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.seek(SeekFrom::End(0)).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);

  // BufWriter + BufReader + AsyncBufReadExt::lines.
  let lines_url = format!("{base}lines.txt");
  {
    let w = fs.open(lines_url.as_str(), OpenOptions::new().write(true).create(true).truncate(true)).await.unwrap();
    let mut bw = BufWriter::with_capacity(8, w);
    bw.write_all(b"alpha\nbeta\ngamma\n").await.unwrap();
    bw.flush().await.unwrap();
    bw.close().await.unwrap();
  }
  {
    let r = fs.open(lines_url.as_str(), OpenOptions::new().read(true)).await.unwrap();
    let br = BufReader::with_capacity(6, r);
    let collected: Vec<String> = br.lines().map(|l| l.unwrap()).collect().await;
    assert_eq!(collected, vec!["alpha", "beta", "gamma"]);
  }

  // futures_util::io::copy with multi-chunk payload.
  let src_url = format!("{base}copy_src.bin");
  let dst_url = format!("{base}copy_dst.bin");
  let payload: Vec<u8> = (0..24 * 1024).map(|i| (i % 251) as u8).collect();
  fs.write_file(src_url.as_str(), payload.clone()).await.unwrap();
  {
    let mut src = fs.open(src_url.as_str(), OpenOptions::new().read(true)).await.unwrap();
    let mut dst = fs.open(dst_url.as_str(), OpenOptions::new().write(true).create(true).truncate(true)).await.unwrap();
    let copied = copy(&mut src, &mut dst).await.unwrap();
    assert_eq!(copied, payload.len() as u64);
    dst.flush().await.unwrap();
    dst.close().await.unwrap();
  }
  assert_eq!(fs.read_bytes(dst_url.as_str()).await.unwrap(), payload);

  // Read-only and write-only permission violations.
  let mut ro = fs.open(lines_url.as_str(), OpenOptions::new().read(true)).await.unwrap();
  assert_io_err(&ro.write(b"nope").await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  assert_io_err(&ro.write(b"").await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  ro.close().await.unwrap();

  let mut wo = fs.open(lines_url.as_str(), OpenOptions::new().write(true)).await.unwrap();
  assert_io_err(&wo.read(&mut [0u8; 4]).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  assert_io_err(&wo.read(&mut []).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  wo.close().await.unwrap();

  // Append mode: writes always append to EOF and keep cursor coherent.
  let app_url = format!("{base}append.txt");
  fs.write_file(app_url.as_str(), "hello").await.unwrap();
  {
    let mut af = fs.open(app_url.as_str(), OpenOptions::new().read(true).append(true)).await.unwrap();
    af.write_all(b" world").await.unwrap();
    assert_eq!(af.stream_position().await.unwrap(), 11);
    assert_eq!(af.seek(SeekFrom::Start(0)).await.unwrap(), 0);
    let mut head = [0u8; 5];
    af.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"hello");
    assert_eq!(af.stream_position().await.unwrap(), 5);
    af.write_all(b"!").await.unwrap();
    assert_eq!(af.stream_position().await.unwrap(), 12);
    af.write_all(b"!!").await.unwrap();
    assert_eq!(af.stream_position().await.unwrap(), 14);
    af.flush().await.unwrap();
    af.close().await.unwrap();
  }
  assert_eq!(fs.read_text(app_url.as_str()).await.unwrap(), "hello world!!!");

  // Write-only append via BufWriter.
  {
    let af = fs.open(app_url.as_str(), OpenOptions::new().append(true)).await.unwrap();
    let mut bw = BufWriter::new(af);
    bw.write_all(b"+tail").await.unwrap();
    bw.flush().await.unwrap();
    bw.close().await.unwrap();
  }
  assert_eq!(fs.read_text(app_url.as_str()).await.unwrap(), "hello world!!!+tail");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn opened_file_async_io_memory() {
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///async_io/").await.unwrap();
  assert_opened_file_async_io(&fs, "memory:///async_io/").await;
}

#[cfg(feature = "local")]
#[tokio::test]
async fn opened_file_async_io_local() {
  let dir = crate::common::TestDir::new("async-io");
  let fs = crate::common::local_fs();
  let base = dir.url("async_io/");
  fs.mkdir_all(&base).await.unwrap();
  assert_opened_file_async_io(&fs, base.as_str()).await;
}

#[test]
fn fs_error_to_io_error_mapping() {
  let cases = [
    (FsErrorCode::NotFound, ErrorKind::NotFound),
    (FsErrorCode::AlreadyExists, ErrorKind::AlreadyExists),
    (FsErrorCode::NotADirectory, ErrorKind::NotADirectory),
    (FsErrorCode::IsADirectory, ErrorKind::IsADirectory),
    (FsErrorCode::DirectoryNotEmpty, ErrorKind::DirectoryNotEmpty),
    (FsErrorCode::PermissionDenied, ErrorKind::PermissionDenied),
    (FsErrorCode::InterceptDenied, ErrorKind::PermissionDenied),
    (FsErrorCode::Busy, ErrorKind::ResourceBusy),
    (FsErrorCode::CrossesDevices, ErrorKind::CrossesDevices),
    (FsErrorCode::NotSupported, ErrorKind::Unsupported),
    (FsErrorCode::NoProvider, ErrorKind::Unsupported),
    (FsErrorCode::InvalidPath, ErrorKind::InvalidInput),
    (FsErrorCode::VersionMismatch, ErrorKind::Other),
    (FsErrorCode::Unknown, ErrorKind::Other),
  ];
  for (code, expected_kind) in cases {
    let fs_err = FsError::new(code, None, format!("test {code}"));
    let io_err: std::io::Error = fs_err.clone().into();
    assert_eq!(io_err.kind(), expected_kind, "code={code:?}");
    let inner = io_err.get_ref().and_then(|e| e.downcast_ref::<FsError>()).expect("inner FsError missing");
    assert_eq!(inner, &fs_err);
  }
}

#[tokio::test]
async fn opened_file_drains_pending_write_before_flush_close_read_and_seek() {
  use cordis_fs::OpenOptions;
  use futures_util::io::{AsyncRead, AsyncSeek, AsyncWrite};
  use mock_io::{MockFileState, open_mock, poll_once_pending};
  use std::pin::Pin;

  async fn open_gated() -> (cordis_fs::OpenedFile, std::sync::Arc<MockFileState>) {
    open_mock("gated:", MockFileState::with_write_gate(), OpenOptions::new().read(true).write(true)).await
  }

  // 1. Pending write drained before poll_flush.
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"hello"));
    poll_once_pending(|cx| Pin::new(&mut f).poll_flush(cx));
    st.release_write();
    AsyncWriteExt::flush(&mut f).await.unwrap();
    assert_eq!(*st.data.lock().unwrap(), b"hello");
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_end", "flush"]);
    assert_eq!(AsyncSeekExt::stream_position(&mut f).await.unwrap(), 5);
  }

  // 2. Pending write drained before poll_close.
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"world"));
    poll_once_pending(|cx| Pin::new(&mut f).poll_close(cx));
    assert!(!f.is_closed());
    st.release_write();
    AsyncWriteExt::close(&mut f).await.unwrap();
    assert!(f.is_closed());
    assert_eq!(*st.data.lock().unwrap(), b"world");
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_end", "close"]);
  }

  // 3. Pending write drained before poll_read (cursor updates to 5 before read runs).
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"hello"));
    let mut buf = [0u8; 8];
    poll_once_pending(|cx| Pin::new(&mut f).poll_read(cx, &mut buf));
    st.release_write();
    let n = AsyncReadExt::read(&mut f, &mut buf).await.unwrap();
    assert_eq!(n, 0, "cursor should have advanced to EOF (5) after draining write");
    assert_eq!(*st.data.lock().unwrap(), b"hello");
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_end", "read"]);
  }

  // 4. Pending write drained before poll_seek (Current and End).
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"abcde"));
    poll_once_pending(|cx| Pin::new(&mut f).poll_seek(cx, SeekFrom::Current(0)));
    st.release_write();
    let pos = AsyncSeekExt::seek(&mut f, SeekFrom::Current(0)).await.unwrap();
    assert_eq!(pos, 5);
    assert_eq!(*st.data.lock().unwrap(), b"abcde");

    st.write_released.store(false, std::sync::atomic::Ordering::SeqCst);
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"fg"));
    poll_once_pending(|cx| Pin::new(&mut f).poll_seek(cx, SeekFrom::End(0)));
    st.release_write();
    let end = AsyncSeekExt::seek(&mut f, SeekFrom::End(0)).await.unwrap();
    assert_eq!(end, 7);
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_end", "write_start", "write_end", "stat"]);
  }
}

#[tokio::test]
async fn opened_file_poll_close_cancellation_keeps_is_closed_false() {
  use cordis_fs::OpenOptions;
  use futures_util::io::AsyncWrite;
  use mock_io::{MockFileState, open_mock, poll_once_pending};
  use std::pin::Pin;

  let (mut f, st) = open_mock("cgate:", MockFileState::with_close_gate(), OpenOptions::new().write(true)).await;
  poll_once_pending(|cx| Pin::new(&mut f).poll_close(cx));
  assert!(!f.is_closed(), "cancelling poll_close mid-flight must keep is_closed() == false");

  st.release_close();
  AsyncWriteExt::close(&mut f).await.unwrap();
  assert!(f.is_closed(), "is_closed() must become true once poll_close completes");
}

#[tokio::test]
async fn opened_file_append_mode_makes_zero_stat_calls() {
  use cordis_fs::OpenOptions;
  use mock_io::{MockFileState, open_mock};
  use std::sync::atomic::Ordering;

  let (mut f, st) = open_mock("cnt:", MockFileState::with_append_counting(), OpenOptions::new().append(true)).await;
  for chunk in [b"one\n".as_slice(), b"two\n".as_slice(), b"three\n".as_slice()] {
    AsyncWriteExt::write_all(&mut f, chunk).await.unwrap();
  }
  assert_eq!(st.stat_calls.load(Ordering::SeqCst), 0, "append-mode poll_write must make zero stat() calls");
  assert_eq!(st.write_calls.load(Ordering::SeqCst), 3);
  assert_eq!(*st.data.lock().unwrap(), b"one\ntwo\nthree\n");
}

#[cfg(any(feature = "memory", feature = "local"))]
async fn assert_concurrent_append_cursor_accuracy(fs: &Fs, url: &str) {
  fs.write_file(url, "").await.unwrap();
  let tasks = 4usize;
  let writes_per_task = 25usize;
  let mut handles = Vec::with_capacity(tasks);
  for tid in 0..tasks {
    let fs = fs.clone();
    let url = url.to_owned();
    handles.push(tokio::spawn(async move {
      let mut f = fs.open(url.as_str(), OpenOptions::new().read(true).append(true)).await.unwrap();
      let mut prev_pos = 0u64;
      for seq in 0..writes_per_task {
        let rec = format!("T{tid:02}-{seq:03}\n");
        f.write_all(rec.as_bytes()).await.unwrap();
        let pos = f.stream_position().await.unwrap();
        assert!(pos >= prev_pos + rec.len() as u64, "cursor went backwards or under-advanced: prev={prev_pos} pos={pos}");
        prev_pos = pos;
      }
      f.close().await.unwrap();
    }));
  }
  for h in handles {
    h.await.unwrap();
  }
  let text = fs.read_text(url).await.unwrap();
  let mut lines: Vec<&str> = text.lines().collect();
  lines.sort_unstable();
  assert_eq!(lines.len(), tasks * writes_per_task);
  let mut expected = Vec::with_capacity(tasks * writes_per_task);
  for tid in 0..tasks {
    for seq in 0..writes_per_task {
      expected.push(format!("T{tid:02}-{seq:03}"));
    }
  }
  expected.sort_unstable();
  assert_eq!(lines, expected);

  // Subsequent append reports exact new end-of-file cursor.
  let mut tail = fs.open(url, OpenOptions::new().read(true).append(true)).await.unwrap();
  tail.write_all(b"END\n").await.unwrap();
  assert_eq!(tail.stream_position().await.unwrap(), (text.len() + 4) as u64);
  tail.close().await.unwrap();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn opened_file_concurrent_append_cursor_accuracy_memory() {
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  assert_concurrent_append_cursor_accuracy(&fs, "memory:///conc_append.log").await;
}

#[cfg(feature = "local")]
#[tokio::test]
async fn opened_file_concurrent_append_cursor_accuracy_local() {
  let dir = crate::common::TestDir::new("conc-append");
  let fs = crate::common::local_fs();
  let url = dir.url("conc_append.log");
  assert_concurrent_append_cursor_accuracy(&fs, url.as_str()).await;
}

#[tokio::test]
async fn opened_file_poll_write_cancellation_drains_mismatched_writes() {
  use cordis_fs::OpenOptions;
  use futures_util::io::{AsyncSeekExt, AsyncWrite, AsyncWriteExt};
  use mock_io::{MockFileState, open_mock, poll_once_pending};
  use std::{pin::Pin, sync::atomic::Ordering};

  async fn open_gated() -> (cordis_fs::OpenedFile, std::sync::Arc<MockFileState>) {
    open_mock("wgate:", MockFileState::with_write_gate(), OpenOptions::new().read(true).write(true)).await
  }

  // 1. Cancelled large write followed by a smaller write_all (must not panic or return n > buf.len()).
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"0123456789"));
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"hi"));
    st.release_write();
    f.write_all(b"hi").await.unwrap();
    assert_eq!(*st.data.lock().unwrap(), b"0123456789hi");
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_end", "write_start", "write_end"]);
    assert_eq!(f.stream_position().await.unwrap(), 12);
  }

  // 2. Cancelled pending write followed by a same-length write with different bytes (must not silently drop new write).
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"aaaa"));
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"bbbb"));
    st.release_write();
    f.write_all(b"bbbb").await.unwrap();
    assert_eq!(*st.data.lock().unwrap(), b"aaaabbbb");
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_end", "write_start", "write_end"]);
    assert_eq!(f.stream_position().await.unwrap(), 8);
  }

  // 3. Cancelled pending write followed by an empty write (must drain prior write, advance cursor, and return Ok(0)).
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"hello"));
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b""));
    st.release_write();
    let n = f.write(b"").await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(*st.data.lock().unwrap(), b"hello");
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_end"]);
    assert_eq!(f.stream_position().await.unwrap(), 5);
  }

  // 4. Cancelled pending write that fails propagates its error on drain and leaves cursor/state clean for subsequent writes.
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write(cx, b"failing-write"));
    st.fail_next_write.store(true, Ordering::SeqCst);
    st.release_write();
    let err = f.write(b"ok").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert_eq!(*st.data.lock().unwrap(), b"");
    assert_eq!(*st.events.lock().unwrap(), vec!["write_start", "write_err"]);
    assert_eq!(f.stream_position().await.unwrap(), 0);
    f.write_all(b"ok").await.unwrap();
    assert_eq!(*st.data.lock().unwrap(), b"ok");
    assert_eq!(f.stream_position().await.unwrap(), 2);
  }
}

#[cfg(any(feature = "memory", feature = "local"))]
async fn assert_opened_file_vectored_io(fs: &Fs, base: &str) {
  use cordis_fs::FileHandle;
  use std::io::{IoSlice, IoSliceMut};

  let url = format!("{base}vectored.bin");
  let mut f = fs.open(url.as_str(), OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();

  // Positional write_vectored_at with interspersed empty slices and all-empty slices.
  assert_eq!(f.write_vectored_at(0, &[]).await.unwrap(), 0);
  assert_eq!(f.write_vectored_at(0, &[IoSlice::new(b""), IoSlice::new(b"")]).await.unwrap(), 0);
  let written = f.write_vectored_at(0, &[IoSlice::new(b""), IoSlice::new(b"hello"), IoSlice::new(b""), IoSlice::new(b" "), IoSlice::new(b"world!")]).await.unwrap();
  assert_eq!(written, 12);

  // Positional read_vectored_at with all-empty slices, exact scatter, and partial EOF.
  assert_eq!(f.read_vectored_at(0, &mut []).await.unwrap(), 0);
  assert_eq!(f.read_vectored_at(0, &mut [IoSliceMut::new(&mut []), IoSliceMut::new(&mut [])]).await.unwrap(), 0);
  let (mut a, mut b, mut c) = ([0u8; 5], [0u8; 1], [0u8; 6]);
  let n = f.read_vectored_at(0, &mut [IoSliceMut::new(&mut []), IoSliceMut::new(&mut a), IoSliceMut::new(&mut b), IoSliceMut::new(&mut c)]).await.unwrap();
  assert_eq!(n, 12);
  assert_eq!(&a, b"hello");
  assert_eq!(&b, b" ");
  assert_eq!(&c, b"world!");

  // Partial EOF read across multiple slices.
  let (mut p1, mut p2, mut p3) = ([0u8; 3], [0u8; 5], [0xAAu8; 4]);
  let n = f.read_vectored_at(6, &mut [IoSliceMut::new(&mut p1), IoSliceMut::new(&mut p2), IoSliceMut::new(&mut p3)]).await.unwrap();
  assert_eq!(n, 6);
  assert_eq!(&p1, b"wor");
  assert_eq!(&p2[..3], b"ld!");
  assert_eq!(&p2[3..], &[0, 0]);
  assert_eq!(&p3, &[0xAA; 4]);

  // Past-EOF positional read returns 0.
  let mut past = [0u8; 4];
  assert_eq!(f.read_vectored_at(100, &mut [IoSliceMut::new(&mut past)]).await.unwrap(), 0);

  // Overwrite at non-zero offset via write_vectored_at.
  assert_eq!(f.write_vectored_at(6, &[IoSlice::new(b"ru"), IoSlice::new(b"st")]).await.unwrap(), 4);
  assert_eq!(f.read_at(0, 12).await.unwrap(), b"hello rustd!");

  // AsyncWriteExt::write_vectored and AsyncReadExt::read_vectored update cursor cleanly.
  assert_eq!(f.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  let w = f.write_vectored(&[IoSlice::new(b"AB"), IoSlice::new(b""), IoSlice::new(b"CDEF")]).await.unwrap();
  assert_eq!(w, 6);
  assert_eq!(f.stream_position().await.unwrap(), 6);
  assert_eq!(f.write_vectored(&[IoSlice::new(b"")]).await.unwrap(), 0);
  assert_eq!(f.stream_position().await.unwrap(), 6);

  assert_eq!(f.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  let (mut r1, mut r2) = ([0u8; 2], [0u8; 4]);
  let r = f.read_vectored(&mut [IoSliceMut::new(&mut r1), IoSliceMut::new(&mut []), IoSliceMut::new(&mut r2)]).await.unwrap();
  assert_eq!(r, 6);
  assert_eq!(&r1, b"AB");
  assert_eq!(&r2, b"CDEF");
  assert_eq!(f.stream_position().await.unwrap(), 6);
  assert_eq!(f.read_vectored(&mut [IoSliceMut::new(&mut [])]).await.unwrap(), 0);
  assert_eq!(f.stream_position().await.unwrap(), 6);

  // FileHandle trait forwarding on OpenedFile.
  let chunks = FileHandle::read_vectored_at(&f, 0, vec![2, 0, 4]).await.unwrap();
  assert_eq!(chunks, vec![b"AB".to_vec(), Vec::new(), b"CDEF".to_vec()]);
  assert_eq!(FileHandle::write_vectored_at(&f, 0, vec![b"xy".to_vec(), b"zw".to_vec()]).await.unwrap(), 4);
  assert_eq!(f.read_at(0, 6).await.unwrap(), b"xyzwEF");

  // >1024 slices (exceeding Unix IOV_MAX = 1024) for both write_vectored_at and read_vectored_at.
  let many_url = format!("{base}many_iov.bin");
  let many = fs.open(many_url.as_str(), OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();
  let slice_count = 1200usize;
  let owned_src: Vec<[u8; 3]> = (0..slice_count).map(|i| [(i % 251) as u8, ((i / 3) % 251) as u8, ((i * 7) % 251) as u8]).collect();
  let write_slices: Vec<IoSlice<'_>> = owned_src.iter().map(|b| IoSlice::new(b)).collect();
  assert_eq!(many.write_vectored_at(0, &write_slices).await.unwrap(), slice_count * 3);

  let mut owned_dst: Vec<[u8; 3]> = vec![[0u8; 3]; slice_count];
  let mut read_slices: Vec<IoSliceMut<'_>> = owned_dst.iter_mut().map(|b| IoSliceMut::new(b)).collect();
  assert_eq!(many.read_vectored_at(0, &mut read_slices).await.unwrap(), slice_count * 3);
  assert_eq!(owned_dst, owned_src);
  many.close().await.unwrap();

  // Append mode with AsyncWriteExt::write_vectored keeps cursor coherent.
  let app_url = format!("{base}vectored_append.txt");
  fs.write_file(app_url.as_str(), "init").await.unwrap();
  {
    let mut af = fs.open(app_url.as_str(), OpenOptions::new().read(true).append(true)).await.unwrap();
    let n = af.write_vectored(&[IoSlice::new(b"-one"), IoSlice::new(b"-two")]).await.unwrap();
    assert_eq!(n, 8);
    assert_eq!(af.stream_position().await.unwrap(), 12);
    assert_eq!(af.seek(SeekFrom::Start(0)).await.unwrap(), 0);
    let mut head = [0u8; 4];
    assert_eq!(af.read_vectored(&mut [IoSliceMut::new(&mut head)]).await.unwrap(), 4);
    assert_eq!(&head, b"init");
    assert_eq!(af.stream_position().await.unwrap(), 4);
    let n2 = af.write_vectored(&[IoSlice::new(b"!"), IoSlice::new(b"?")]).await.unwrap();
    assert_eq!(n2, 2);
    assert_eq!(af.stream_position().await.unwrap(), 14);
    af.close().await.unwrap();
  }
  assert_eq!(fs.read_text(app_url.as_str()).await.unwrap(), "init-one-two!?");

  // Permission checks (including empty slice arrays).
  let mut ro = fs.open(url.as_str(), OpenOptions::new().read(true)).await.unwrap();
  assert_eq!(ro.write_vectored_at(0, &[IoSlice::new(b"x")]).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ro.write_vectored_at(0, &[]).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_io_err(&ro.write_vectored(&[IoSlice::new(b"x")]).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  assert_io_err(&ro.write_vectored(&[]).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  ro.close().await.unwrap();

  let mut wo = fs.open(url.as_str(), OpenOptions::new().write(true)).await.unwrap();
  assert_eq!(wo.read_vectored_at(0, &mut [IoSliceMut::new(&mut [0u8; 2])]).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(wo.read_vectored_at(0, &mut []).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_io_err(&wo.read_vectored(&mut [IoSliceMut::new(&mut [0u8; 2])]).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  assert_io_err(&wo.read_vectored(&mut []).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  wo.close().await.unwrap();

  // Closed handle checks (including empty slice arrays).
  f.close().await.unwrap();
  assert_eq!(f.read_vectored_at(0, &mut [IoSliceMut::new(&mut [0u8; 2])]).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(f.read_vectored_at(0, &mut []).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(f.write_vectored_at(0, &[IoSlice::new(b"x")]).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(f.write_vectored_at(0, &[]).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_io_err(&f.read_vectored(&mut [IoSliceMut::new(&mut [0u8; 2])]).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.read_vectored(&mut []).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.write_vectored(&[IoSlice::new(b"x")]).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(&f.write_vectored(&[]).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn opened_file_vectored_io_memory() {
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///vectored/").await.unwrap();
  assert_opened_file_vectored_io(&fs, "memory:///vectored/").await;
}

#[cfg(feature = "local")]
#[tokio::test]
async fn opened_file_vectored_io_local() {
  let dir = crate::common::TestDir::new("vectored-io");
  let fs = crate::common::local_fs();
  let base = dir.url("vectored/");
  fs.mkdir_all(&base).await.unwrap();
  assert_opened_file_vectored_io(&fs, base.as_str()).await;

  // Unix offset > i64::MAX guard on LocalFileHandle.
  #[cfg(unix)]
  {
    use std::io::{IoSlice, IoSliceMut};
    let url = format!("{base}off_guard.bin");
    let f = fs.open(url.as_str(), OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();
    let mut b = [0u8; 4];
    assert_eq!(f.read_vectored_at(u64::MAX, &mut [IoSliceMut::new(&mut b)]).await.unwrap(), 0);
    assert_eq!(f.write_vectored_at(u64::MAX, &[IoSlice::new(b"hi")]).await.unwrap_err().code, FsErrorCode::InvalidPath);
    f.close().await.unwrap();
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_vectored_write_enforces_quota_atomically() {
  use std::io::IoSlice;

  let fs = Fs::new();
  let _guard = fs.mount("memq:", Arc::new(cordis_fs::MemoryFs::with_limits(10, 12, 16))).unwrap();
  let f = fs.open("memq:///q.bin", OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();
  assert_eq!(f.write_vectored_at(0, &[IoSlice::new(b"1234"), IoSlice::new(b"56")]).await.unwrap(), 6);

  // Exceeds max_file_bytes (6 + 5 = 11 > 10): must fail atomically without partial write.
  let file_limit_err = f.write_vectored_at(6, &[IoSlice::new(b"ab"), IoSlice::new(b"cde")]).await.expect_err("exceeding max_file_bytes must fail");
  assert_eq!(file_limit_err.code, FsErrorCode::PermissionDenied);
  assert!(file_limit_err.message.contains("exceeds limit of 10 bytes"), "unexpected file limit error: {file_limit_err}");
  assert_eq!(f.read_at(0, 16).await.unwrap(), b"123456");

  // Second file consumes remaining total quota (12 - 6 = 6 bytes).
  let f2 = fs.open("memq:///q2.bin", OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();
  let total_limit_err = f2.write_vectored_at(0, &[IoSlice::new(b"xxxx"), IoSlice::new(b"yyy")]).await.expect_err("exceeding total quota must fail");
  assert_eq!(total_limit_err.code, FsErrorCode::PermissionDenied);
  assert!(total_limit_err.message.contains("exceeds limit of 12 bytes"), "unexpected total quota error: {total_limit_err}");
  assert_eq!(f2.read_at(0, 16).await.unwrap(), b"");
  assert_eq!(f2.write_vectored_at(0, &[IoSlice::new(b"xxx"), IoSlice::new(b"yyy")]).await.unwrap(), 6);
  assert_eq!(f2.read_at(0, 16).await.unwrap(), b"xxxyyy");
}

#[tokio::test]
async fn file_handle_default_vectored_fallback() {
  use cordis_fs::OpenOptions;
  use futures_util::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
  use std::io::{IoSlice, IoSliceMut, SeekFrom};

  let mut f = mock_io::open_fallback(OpenOptions::new().read(true).write(true)).await;

  assert_eq!(f.write_vectored(&[IoSlice::new(b"foo"), IoSlice::new(b""), IoSlice::new(b"bar")]).await.unwrap(), 6);
  assert_eq!(f.stream_position().await.unwrap(), 6);
  assert_eq!(f.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  let (mut a, mut b, mut c) = ([0u8; 2], [0u8; 4], [0u8; 3]);
  assert_eq!(f.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b), IoSliceMut::new(&mut c)]).await.unwrap(), 6);
  assert_eq!(&a, b"fo");
  assert_eq!(&b, b"obar");
  assert_eq!(&c, &[0, 0, 0]);
}

#[tokio::test]
async fn opened_file_poll_read_vectored_scatters_sequentially_across_pending() {
  use cordis_fs::OpenOptions;
  use futures_util::io::{AsyncRead, AsyncReadExt, AsyncSeekExt};
  use mock_io::{MockFileState, open_mock, poll_once_pending};
  use std::{
    io::{IoSliceMut, SeekFrom},
    pin::Pin,
    sync::atomic::Ordering,
  };

  async fn open_gated(data: &[u8]) -> (cordis_fs::OpenedFile, std::sync::Arc<MockFileState>) {
    open_mock("rgate:", MockFileState::with_read_gate(data), OpenOptions::new().read(true)).await
  }

  // 1. Different IoSliceMut layout across Poll::Pending (same total capacity, spills across slices).
  {
    let (mut f, st) = open_gated(b"0123456789ABCDEF").await;
    let (mut init_a, mut init_b) = ([0u8; 6], [0u8; 4]);
    poll_once_pending(|cx| Pin::new(&mut f).poll_read_vectored(cx, &mut [IoSliceMut::new(&mut init_a), IoSliceMut::new(&mut init_b)]));
    st.release_read();

    let (mut a, mut b, mut c) = ([0u8; 2], [0u8; 5], [0u8; 3]);
    let n = f.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b), IoSliceMut::new(&mut c)]).await.unwrap();
    assert_eq!(n, 10);
    assert_eq!(&a, b"01");
    assert_eq!(&b, b"23456");
    assert_eq!(&c, b"789");
    assert_eq!(f.stream_position().await.unwrap(), 10);
    let mut rest = Vec::new();
    f.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"ABCDEF");
  }

  // 2. Shorter total capacity on re-poll advances cursor only by copied bytes without dropping middle bytes.
  {
    let (mut f, st) = open_gated(b"0123456789ABCDEF").await;
    let (mut init_a, mut init_b) = ([0u8; 6], [0u8; 4]);
    poll_once_pending(|cx| Pin::new(&mut f).poll_read_vectored(cx, &mut [IoSliceMut::new(&mut init_a), IoSliceMut::new(&mut init_b)]));
    st.release_read();

    let (mut a, mut b) = ([0u8; 2], [0u8; 3]);
    let n = f.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).await.unwrap();
    assert_eq!(n, 5);
    assert_eq!(&a, b"01");
    assert_eq!(&b, b"234");
    assert_eq!(f.stream_position().await.unwrap(), 5);
    let mut rest = Vec::new();
    f.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"56789ABCDEF");
  }

  // 3. Interspersed empty slices in both initial poll (empty chunks) and re-poll (empty bufs).
  {
    let (mut f, st) = open_gated(b"abcdefghijkl").await;
    let (mut init_a, mut init_b) = ([0u8; 5], [0u8; 4]);
    poll_once_pending(|cx| Pin::new(&mut f).poll_read_vectored(cx, &mut [IoSliceMut::new(&mut []), IoSliceMut::new(&mut init_a), IoSliceMut::new(&mut []), IoSliceMut::new(&mut init_b)]));
    st.release_read();

    let (mut a, mut b, mut c) = ([0u8; 2], [0u8; 4], [0xCCu8; 5]);
    let n = f
      .read_vectored(&mut [
        IoSliceMut::new(&mut []),
        IoSliceMut::new(&mut a),
        IoSliceMut::new(&mut []),
        IoSliceMut::new(&mut []),
        IoSliceMut::new(&mut b),
        IoSliceMut::new(&mut []),
        IoSliceMut::new(&mut c),
      ])
      .await
      .unwrap();
    assert_eq!(n, 9);
    assert_eq!(&a, b"ab");
    assert_eq!(&b, b"cdef");
    assert_eq!(&c[..3], b"ghi");
    assert_eq!(&c[3..], &[0xCC, 0xCC]);
    assert_eq!(f.stream_position().await.unwrap(), 9);
    let mut rest = Vec::new();
    f.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"jkl");
  }

  // 4. All-empty bufs on re-poll across Poll::Pending returns 0 and leaves cursor unchanged.
  {
    let (mut f, st) = open_gated(b"hello world").await;
    let (mut init_a, mut init_b) = ([0u8; 5], [0u8; 6]);
    poll_once_pending(|cx| Pin::new(&mut f).poll_read_vectored(cx, &mut [IoSliceMut::new(&mut init_a), IoSliceMut::new(&mut init_b)]));
    st.release_read();

    let n = f.read_vectored(&mut [IoSliceMut::new(&mut []), IoSliceMut::new(&mut [])]).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(f.stream_position().await.unwrap(), 0);
    let mut all = Vec::new();
    f.read_to_end(&mut all).await.unwrap();
    assert_eq!(all, b"hello world");

    // Also verify empty slice array (&mut []) at a non-zero cursor.
    assert_eq!(f.seek(SeekFrom::Start(3)).await.unwrap(), 3);
    st.read_released.store(false, Ordering::SeqCst);
    let mut init_c = [0u8; 4];
    poll_once_pending(|cx| Pin::new(&mut f).poll_read_vectored(cx, &mut [IoSliceMut::new(&mut init_c)]));
    st.release_read();

    let n = f.read_vectored(&mut []).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(f.stream_position().await.unwrap(), 3);
    let mut tail = Vec::new();
    f.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"lo world");
  }
}

#[tokio::test]
async fn opened_file_poll_write_vectored_pending_cancel_and_buffer_change() {
  use cordis_fs::OpenOptions;
  use futures_util::io::{AsyncSeekExt, AsyncWrite, AsyncWriteExt};
  use mock_io::{MockFileState, open_mock, poll_once_pending};
  use std::{io::IoSlice, pin::Pin, sync::atomic::Ordering};

  async fn open_gated() -> (cordis_fs::OpenedFile, std::sync::Arc<MockFileState>) {
    open_mock("vwgate:", MockFileState::with_vec_write_gate(), OpenOptions::new().read(true).write(true).create(true)).await
  }

  // 1. Poll::Pending resumed with identical vectored slices completes once and advances cursor.
  {
    let (mut f, st) = open_gated().await;
    let slices = [IoSlice::new(b"ab"), IoSlice::new(b""), IoSlice::new(b"cde")];
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &slices));
    st.release_write();
    let n = f.write_vectored(&slices).await.unwrap();
    assert_eq!(n, 5);
    assert_eq!(*st.data.lock().unwrap(), b"abcde");
    assert_eq!(*st.events.lock().unwrap(), vec!["vec_write_start", "vec_write_end"]);
    assert_eq!(f.stream_position().await.unwrap(), 5);
  }

  // 2. Cancelled pending vectored write followed by smaller vectored write drains prior write first.
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &[IoSlice::new(b"01234"), IoSlice::new(b"56789")]));
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &[IoSlice::new(b"h"), IoSlice::new(b"i")]));
    st.release_write();
    let n = f.write_vectored(&[IoSlice::new(b"h"), IoSlice::new(b"i")]).await.unwrap();
    assert_eq!(n, 2);
    assert_eq!(*st.data.lock().unwrap(), b"0123456789hi");
    assert_eq!(*st.events.lock().unwrap(), vec!["vec_write_start", "vec_write_end", "vec_write_start", "vec_write_end"]);
    assert_eq!(f.stream_position().await.unwrap(), 12);
  }

  // 3. Cancelled pending vectored write followed by same-length changed buffer drains prior write and writes new data.
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &[IoSlice::new(b"aa"), IoSlice::new(b"aa")]));
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &[IoSlice::new(b"bb"), IoSlice::new(b"bb")]));
    st.release_write();
    let n = f.write_vectored(&[IoSlice::new(b"bb"), IoSlice::new(b"bb")]).await.unwrap();
    assert_eq!(n, 4);
    assert_eq!(*st.data.lock().unwrap(), b"aaaabbbb");
    assert_eq!(*st.events.lock().unwrap(), vec!["vec_write_start", "vec_write_end", "vec_write_start", "vec_write_end"]);
    assert_eq!(f.stream_position().await.unwrap(), 8);
  }

  // 4. Cancelled pending vectored write followed by all-empty slices drains prior write and returns Ok(0).
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &[IoSlice::new(b"hel"), IoSlice::new(b"lo")]));
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &[IoSlice::new(b""), IoSlice::new(b"")]));
    st.release_write();
    let n = f.write_vectored(&[IoSlice::new(b""), IoSlice::new(b"")]).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(*st.data.lock().unwrap(), b"hello");
    assert_eq!(*st.events.lock().unwrap(), vec!["vec_write_start", "vec_write_end"]);
    assert_eq!(f.stream_position().await.unwrap(), 5);
  }

  // 5. Cancelled pending vectored write that fails propagates error on drain and leaves cursor clean.
  {
    let (mut f, st) = open_gated().await;
    poll_once_pending(|cx| Pin::new(&mut f).poll_write_vectored(cx, &[IoSlice::new(b"fail"), IoSlice::new(b"-vec")]));
    st.fail_next_write.store(true, Ordering::SeqCst);
    st.release_write();
    let err = f.write_vectored(&[IoSlice::new(b"o"), IoSlice::new(b"k")]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert_eq!(*st.data.lock().unwrap(), b"");
    assert_eq!(*st.events.lock().unwrap(), vec!["vec_write_start", "vec_write_err"]);
    assert_eq!(f.stream_position().await.unwrap(), 0);
    let n = f.write_vectored(&[IoSlice::new(b"o"), IoSlice::new(b"k")]).await.unwrap();
    assert_eq!(n, 2);
    assert_eq!(*st.data.lock().unwrap(), b"ok");
    assert_eq!(f.stream_position().await.unwrap(), 2);
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
#[tokio::test]
async fn opened_file_tokio_io_traits() {
  use std::io::IoSlice;

  let dir = crate::common::TestDir::new("tokio-io");
  let fs = crate::common::local_fs();
  let url = dir.url("tokio.txt");

  let mut f = fs.open(&url, OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();
  tokio::io::AsyncWriteExt::write_all(&mut f, b"hello ").await.unwrap();
  let n = tokio::io::AsyncWriteExt::write_vectored(&mut f, &[IoSlice::new(b"tokio"), IoSlice::new(b"!")]).await.unwrap();
  assert_eq!(n, 6);
  tokio::io::AsyncWriteExt::flush(&mut f).await.unwrap();
  assert_eq!(tokio::io::AsyncSeekExt::stream_position(&mut f).await.unwrap(), 12);

  assert_eq!(tokio::io::AsyncSeekExt::seek(&mut f, SeekFrom::Start(0)).await.unwrap(), 0);
  let mut out = String::new();
  tokio::io::AsyncReadExt::read_to_string(&mut f, &mut out).await.unwrap();
  assert_eq!(out, "hello tokio!");

  assert_eq!(tokio::io::AsyncSeekExt::seek(&mut f, SeekFrom::End(-6)).await.unwrap(), 6);
  let mut tail = [0u8; 6];
  tokio::io::AsyncReadExt::read_exact(&mut f, &mut tail).await.unwrap();
  assert_eq!(&tail, b"tokio!");

  assert_eq!(tokio::io::AsyncSeekExt::seek(&mut f, SeekFrom::Current(-1)).await.unwrap(), 11);
  tokio::io::AsyncWriteExt::write_all(&mut f, b"?").await.unwrap();
  tokio::io::AsyncWriteExt::shutdown(&mut f).await.unwrap();
  assert!(f.is_closed());
  assert_eq!(fs.read_text(&url).await.unwrap(), "hello tokio?");
}

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
#[tokio::test(flavor = "current_thread")]
async fn local_fs_async_ops_offload_and_do_not_stall_single_threaded_runtime() {
  use cordis_fs::{FsProvider, LocalFs, OpContext, OpenedBody, ReadOptions, StatOptions, collect_stream};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  let dir = crate::common::TestDir::new("local-nonblocking-rt");
  let payload = b"hello non-blocking local fs";
  let url_a = dir.url("a.txt");
  let url_b = dir.url("b.txt");
  let batch = [url_a.clone(), url_b.clone()];
  let ctx = OpContext::unconfined();

  // 1. Cold confined LocalFs: constructing any of the 6 async futures must not perform
  //    eager inline filesystem opens, metadata syscalls, reads, or RootCache/watcher setup
  //    on the calling async worker thread. Creating the files only AFTER constructing the
  //    futures proves no blocking I/O ran inline during the method calls.
  let confined = LocalFs::confined(dir.path());
  let fut_stat = confined.stat(url_a.clone(), true, &ctx);
  let fut_read_bytes = confined.read_bytes(url_a.clone(), &ctx);
  let fut_read = confined.read(url_a.clone(), ReadOptions::default(), &ctx);
  let fut_resolve_stat = confined.resolve_and_stat(url_a.clone(), true, &ctx);
  let fut_stat_batch = confined.resolve_and_stat_batch(&batch, StatOptions::default(), &ctx);
  let fut_open_batch = confined.resolve_and_open_batch(&batch, StatOptions::default(), 64 * 1024, &ctx);

  dir.write("a.txt", payload);
  dir.write("b.txt", payload);

  assert_eq!(fut_stat.await.unwrap().size, payload.len() as u64);
  assert_eq!(fut_read_bytes.await.unwrap(), payload);
  let rd = fut_read.await.unwrap();
  assert_eq!(collect_stream(rd.stream).await.unwrap(), payload);
  assert_eq!(fut_resolve_stat.await.unwrap().stats.size, payload.len() as u64);
  let stat_res = fut_stat_batch.await;
  assert_eq!(stat_res.len(), 2);
  assert_eq!(stat_res[0].as_ref().unwrap().stats.size, payload.len() as u64);
  let open_res = fut_open_batch.await;
  assert_eq!(open_res.len(), 2);
  match &open_res[0].as_ref().unwrap().body {
    OpenedBody::Inline(bytes) => assert_eq!(bytes.as_slice(), payload),
    _ => panic!("expected inline body"),
  }

  // 2. Concurrent sibling task on the same single-threaded Tokio runtime makes progress while LocalFs ops run.
  let unconfined = Arc::new(LocalFs::new());
  let confined = Arc::new(LocalFs::confined(dir.path()));
  let stop = Arc::new(AtomicBool::new(false));
  let ticks = Arc::new(AtomicUsize::new(0));
  let stop_bg = Arc::clone(&stop);
  let ticks_bg = Arc::clone(&ticks);
  let ticker = tokio::spawn(async move {
    while !stop_bg.load(Ordering::Acquire) {
      ticks_bg.fetch_add(1, Ordering::AcqRel);
      tokio::task::yield_now().await;
    }
  });

  let mut ops = Vec::new();
  for i in 0..8usize {
    let fs_ref = if i % 2 == 0 { Arc::clone(&confined) } else { Arc::clone(&unconfined) };
    let u = url_a.clone();
    let b = batch.clone();
    ops.push(tokio::spawn(async move {
      let c = OpContext::unconfined();
      for _ in 0..4 {
        assert_eq!(fs_ref.stat(u.clone(), true, &c).await.unwrap().size, payload.len() as u64);
        assert_eq!(fs_ref.read_bytes(u.clone(), &c).await.unwrap(), payload);
        let rd = fs_ref.read(u.clone(), ReadOptions::default(), &c).await.unwrap();
        assert_eq!(collect_stream(rd.stream).await.unwrap(), payload);
        assert_eq!(fs_ref.resolve_and_stat(u.clone(), true, &c).await.unwrap().stats.size, payload.len() as u64);
        assert_eq!(fs_ref.resolve_and_stat_batch(&b, StatOptions::default(), &c).await.len(), 2);
        assert_eq!(fs_ref.resolve_and_open_batch(&b, StatOptions::default(), 64 * 1024, &c).await.len(), 2);
      }
    }));
  }
  for h in ops {
    h.await.unwrap();
  }
  stop.store(true, Ordering::Release);
  ticker.await.unwrap();
  assert!(ticks.load(Ordering::Acquire) > 0, "sibling async task was stalled on single-threaded Tokio runtime");
}
