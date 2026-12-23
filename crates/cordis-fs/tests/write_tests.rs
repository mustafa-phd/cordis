#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_fs::entry::{EntryType, Stats, TransferOptions, WriteOptions, WriteResult};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::fs::Fs;
use cordis_fs::provider::{BoxFuture, ByteStream, Capabilities, FsProvider, SupportedOps};
use url::Url;

struct InterceptDeniedRemoveProvider {
  remove_calls: AtomicUsize,
}

impl FsProvider for InterceptDeniedRemoveProvider {
  fn capabilities(&self) -> Capabilities {
    Capabilities { exclusive: true, ..Capabilities::default() }
  }

  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { write: true, stat: true, rename: true, remove: true, ..SupportedOps::default() }
  }

  fn write(&self, _url: Url, _body: ByteStream, _options: TransferOptions) -> BoxFuture<'_, FsResult<WriteResult>> {
    Box::pin(async { Ok(WriteResult::default()) })
  }

  fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
    Box::pin(async { Ok(Stats { entry_type: EntryType::File, size: 0, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None }) })
  }

  fn rename(&self, url: Url, _dest: Url) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move { Err(FsError::new(FsErrorCode::Unknown, Some(url), "simulated rename failure")) })
  }

  fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
    self.remove_calls.fetch_add(1, Ordering::SeqCst);
    Box::pin(async move { Err(FsError::intercept_denied(Some(url), "remove denied by intercept policy")) })
  }
}

#[tokio::test]
async fn staged_atomic_write_attempts_temp_cleanup_on_rename_error() {
  let provider = Arc::new(InterceptDeniedRemoveProvider { remove_calls: AtomicUsize::new(0) });
  let fs = Fs::new();
  let _g = fs.mount("mock:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();
  let err = fs.write_file("mock:///dir/file.txt", b"data".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert!(provider.remove_calls.load(Ordering::SeqCst) >= 1);
}

struct RecordingWriteProvider {
  recorded: std::sync::Mutex<Vec<TransferOptions>>,
}

impl FsProvider for RecordingWriteProvider {
  fn capabilities(&self) -> Capabilities {
    Capabilities { exclusive: true, append: true, ..Capabilities::default() }
  }

  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { write: true, stat: true, rename: true, remove: true, ..SupportedOps::default() }
  }

  fn write(&self, _url: Url, _body: ByteStream, options: TransferOptions) -> BoxFuture<'_, FsResult<WriteResult>> {
    self.recorded.lock().unwrap().push(options);
    Box::pin(async { Ok(WriteResult::default()) })
  }

  fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
    Box::pin(async move { Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")) })
  }

  fn rename(&self, _src: Url, _dest: Url) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async { Ok(()) })
  }

  fn remove(&self, _url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async { Ok(()) })
  }
}

#[tokio::test]
async fn write_pipeline_forwards_sync_for_direct_append_and_atomic_writes() {
  let provider = Arc::new(RecordingWriteProvider { recorded: std::sync::Mutex::new(Vec::new()) });
  let fs = Fs::new();
  let _g = fs.mount("rec:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();

  // Direct write with sync: false
  fs.write_file("rec:///a.txt", "one", WriteOptions::default()).await.unwrap();

  // Direct write with sync: true
  fs.write_file("rec:///a.txt", "two", WriteOptions { sync: true, ..Default::default() }).await.unwrap();

  // Append with sync: true
  fs.append_file("rec:///a.txt", "three", WriteOptions { sync: true, ..Default::default() }).await.unwrap();

  // Staged atomic write with sync: true
  fs.write_file("rec:///b.txt", "four", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();

  // Staged atomic write with sync: false
  fs.write_file("rec:///c.txt", "five", WriteOptions { atomic: true, sync: false, ..Default::default() }).await.unwrap();

  let calls = provider.recorded.lock().unwrap().clone();
  assert_eq!(calls.len(), 5);
  assert!(!calls[0].sync);
  assert!(calls[1].sync);
  assert!(calls[2].sync && calls[2].append);
  assert!(calls[3].sync && calls[3].exclusive);
  assert!(!calls[4].sync && calls[4].exclusive);
}

struct CollidingStreamProvider {
  poll_before_collision: bool,
  write_calls: AtomicUsize,
  rename_calls: AtomicUsize,
  files: std::sync::Mutex<std::collections::HashMap<Url, Vec<u8>>>,
}

impl FsProvider for CollidingStreamProvider {
  fn capabilities(&self) -> Capabilities {
    Capabilities { exclusive: true, ..Capabilities::default() }
  }

  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { write: true, stat: true, rename: true, remove: true, ..SupportedOps::default() }
  }

  fn write(&self, url: Url, mut body: ByteStream, _options: TransferOptions) -> BoxFuture<'_, FsResult<WriteResult>> {
    let call = self.write_calls.fetch_add(1, Ordering::SeqCst);
    Box::pin(async move {
      use futures_util::StreamExt;
      if call == 0 {
        if self.poll_before_collision {
          let _ = body.next().await;
        }
        return Err(FsError::new(FsErrorCode::AlreadyExists, Some(url), "simulated temp collision"));
      }
      let mut data = Vec::new();
      while let Some(chunk) = body.next().await {
        data.extend_from_slice(&chunk?);
      }
      self.files.lock().unwrap().insert(url, data);
      Ok(WriteResult::default())
    })
  }

  fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
    let size = self.files.lock().unwrap().get(&url).map(Vec::len);
    Box::pin(async move {
      match size {
        Some(len) => Ok(Stats { entry_type: EntryType::File, size: len as u64, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None }),
        None => Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")),
      }
    })
  }

  fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
    self.rename_calls.fetch_add(1, Ordering::SeqCst);
    Box::pin(async move {
      let mut files = self.files.lock().unwrap();
      let data = files.remove(&src).ok_or_else(|| FsError::new(FsErrorCode::NotFound, Some(src), "missing temp"))?;
      files.insert(dest, data);
      Ok(())
    })
  }

  fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
    self.files.lock().unwrap().remove(&url);
    Box::pin(async { Ok(()) })
  }
}

#[tokio::test]
async fn staged_streaming_write_retries_with_full_payload_on_unpolled_already_exists() {
  let dest = Url::parse("collide:///dir/file.txt").unwrap();
  let mut initial = std::collections::HashMap::new();
  initial.insert(dest.clone(), b"original-content".to_vec());
  let provider = Arc::new(CollidingStreamProvider { poll_before_collision: false, write_calls: AtomicUsize::new(0), rename_calls: AtomicUsize::new(0), files: std::sync::Mutex::new(initial) });
  let fs = Fs::new();
  let _g = fs.mount("collide:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();

  let stream = cordis_fs::bytes_stream(b"full-stream-payload".to_vec());
  fs.write_file(dest.clone(), stream, WriteOptions { atomic: true, ..Default::default() }).await.unwrap();

  assert_eq!(provider.write_calls.load(Ordering::SeqCst), 2);
  assert_eq!(provider.rename_calls.load(Ordering::SeqCst), 1);
  assert_eq!(provider.files.lock().unwrap().get(&dest).map(Vec::as_slice), Some(b"full-stream-payload".as_slice()));
}

#[tokio::test]
async fn staged_streaming_write_fails_closed_when_polled_before_already_exists() {
  let dest = Url::parse("collide:///dir/file.txt").unwrap();
  let mut initial = std::collections::HashMap::new();
  initial.insert(dest.clone(), b"original-content".to_vec());
  let provider = Arc::new(CollidingStreamProvider { poll_before_collision: true, write_calls: AtomicUsize::new(0), rename_calls: AtomicUsize::new(0), files: std::sync::Mutex::new(initial) });
  let fs = Fs::new();
  let _g = fs.mount("collide:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();

  let stream = cordis_fs::bytes_stream(b"full-stream-payload".to_vec());
  let err = fs.write_file(dest.clone(), stream, WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err();

  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert_eq!(provider.write_calls.load(Ordering::SeqCst), 1);
  assert_eq!(provider.rename_calls.load(Ordering::SeqCst), 0);
  assert_eq!(provider.files.lock().unwrap().get(&dest).map(Vec::as_slice), Some(b"original-content".as_slice()));
}
