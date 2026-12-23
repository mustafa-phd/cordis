use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use url::Url;

use cordis_fs::entry::{TransferOptions, WriteOptions, WriteResult};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::fs::Fs;
use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
use cordis_fs::provider::{BoxFuture, ByteStream, FsProvider, SupportedOps};
use cordis_fs::watcher::{WatchDisposer, WatchOptions, Watcher};

struct ClosingWatchProvider {
  disposed: Arc<AtomicUsize>,
}

impl FsProvider for ClosingWatchProvider {
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { watch: true, ..SupportedOps::default() }
  }

  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    // Simulate concurrent dispose before Fs::watch attaches the returned disposer.
    watcher.dispose();
    let disposed = Arc::clone(&self.disposed);
    Ok(Box::new(move || {
      disposed.fetch_add(1, Ordering::SeqCst);
    }))
  }
}

#[test]
fn watch_invokes_returned_disposer_when_closed_before_attach() {
  let fs = Fs::new();
  let disposed = Arc::new(AtomicUsize::new(0));
  let _guard = fs.mount("mock:///", Arc::new(ClosingWatchProvider { disposed: Arc::clone(&disposed) })).unwrap();

  let watcher = fs.watch("mock:///a.txt", WatchOptions::default()).unwrap();
  assert!(watcher.is_closed());
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "local")]
#[test]
fn dropping_local_fs_watcher_without_dispose_removes_registry_entry_sync() {
  let dir = crate::common::TempDir::new("watch-drop-sync");
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();

  let url = Url::from_directory_path(dir.path()).unwrap();
  let watcher = fs.watch(url, WatchOptions::default()).unwrap();
  let weak = Arc::downgrade(&watcher);

  // Drop without calling watcher.dispose()
  drop(watcher);

  assert!(weak.upgrade().is_none(), "Watcher Arc should be released immediately on drop (no Arc cycle)");
}

#[cfg(feature = "local")]
#[tokio::test]
async fn dropping_local_fs_watcher_without_dispose_stops_task_and_removes_entry_async() {
  use std::sync::Mutex;
  use std::time::{Duration, Instant};

  let dir = crate::common::TempDir::new("watch-drop-async");
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();

  let url = Url::from_directory_path(dir.path()).unwrap();
  let watcher = fs.watch(url, WatchOptions::default()).unwrap();
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
  let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
  let _unsub = watcher.on_ready(move || {
    if let Some(tx) = ready_cell.lock().unwrap().take() {
      let _ = tx.send(());
    }
  });

  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("timed out waiting for watcher on_ready").expect("watcher on_ready channel");

  let weak = Arc::downgrade(&watcher);

  // Drop without calling watcher.dispose()
  drop(watcher);

  // Yield until any momentary background Weak::upgrade completes.
  let deadline = Instant::now() + Duration::from_secs(2);
  while weak.upgrade().is_some() && Instant::now() < deadline {
    tokio::task::yield_now().await;
  }

  assert!(weak.upgrade().is_none(), "Watcher Arc should be released on drop under Tokio runtime");
}

#[cfg(feature = "memory")]
#[test]
fn restricted_watch_succeeds_on_memory_fs() {
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::ALL)).unwrap();

  let watcher = scoped.watch("memory:///allowed/file.txt", WatchOptions::default()).expect("watch on non-symlink MemoryFs succeeds");
  assert_eq!(watcher.url().as_str(), "memory:///allowed/file.txt");
  watcher.dispose();
}

#[test]
fn restricted_watch_enforces_resolve_watch_url_for_symlink_capable_non_file_providers() {
  type WatchResolver = Box<dyn Fn(&Url) -> Option<FsResult<Url>> + Send + Sync>;

  struct CustomWatchProvider {
    ops: SupportedOps,
    resolver: Option<WatchResolver>,
  }

  impl FsProvider for CustomWatchProvider {
    fn supported_ops(&self) -> SupportedOps {
      self.ops
    }

    fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
      Ok(Box::new(|| {}))
    }

    fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
      self.resolver.as_ref().and_then(|f| f(url))
    }
  }

  // 1. Custom provider with `realpath: true` and `resolve_watch_url` implemented.
  let fs = Fs::new();
  let _guard = fs
    .mount(
      "custom:",
      Arc::new(CustomWatchProvider {
        ops: SupportedOps { watch: true, realpath: true, ..SupportedOps::default() },
        resolver: Some(Box::new(|url| match url.path() {
          "/allowed/internal_link" => Some(Ok(Url::parse("custom:///allowed/real.txt").unwrap())),
          "/allowed/escape_link" => Some(Ok(Url::parse("custom:///secret/marker.txt").unwrap())),
          "/allowed/error_link" => Some(Err(FsError::new(FsErrorCode::PermissionDenied, Some(url.clone()), "simulated watch resolution error"))),
          _ => Some(Ok(url.clone())),
        })),
      }),
    )
    .unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow("custom:///allowed/", FsPermissionSet::ALL)).unwrap();

  // Allowed canonical target succeeds and watcher uses the canonical URL.
  let ok_watcher = scoped.watch("custom:///allowed/internal_link", WatchOptions::default()).expect("allowed canonical watch succeeds");
  assert_eq!(ok_watcher.url().as_str(), "custom:///allowed/real.txt");
  ok_watcher.dispose();

  // Escaping canonical target is denied with InterceptDenied.
  let escape_err = scoped.watch("custom:///allowed/escape_link", WatchOptions::default()).err().expect("escaping canonical watch must be denied");
  assert_eq!(escape_err.code, FsErrorCode::InterceptDenied);

  // Errors from resolve_watch_url are propagated.
  let resolve_err = scoped.watch("custom:///allowed/error_link", WatchOptions::default()).err().expect("resolve_watch_url error must propagate");
  assert_eq!(resolve_err.code, FsErrorCode::PermissionDenied);

  // 2. Realpath-capable non-file providers without `resolve_watch_url` fail closed under policy,
  //    while unrestricted views continue to succeed.
  let fs = Fs::new();
  let _guard = fs.mount("realpath-only:", Arc::new(CustomWatchProvider { ops: SupportedOps { watch: true, realpath: true, ..SupportedOps::default() }, resolver: None })).unwrap();

  let target_url = "realpath-only:///allowed/file.txt";
  let unrestricted_watcher = fs.watch(target_url, WatchOptions::default()).expect("unrestricted watch succeeds without resolve_watch_url");
  unrestricted_watcher.dispose();

  let scoped = fs.with_intercept(FsIntercept::allow("realpath-only:///allowed/", FsPermissionSet::ALL)).unwrap();
  let denied = scoped.watch(target_url, WatchOptions::default()).err().expect("restricted watch must fail closed when resolve_watch_url returns None");
  assert_eq!(denied.code, FsErrorCode::InterceptDenied);
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn append_file_fails_closed_on_symlink_outside_policy() {
  use std::os::unix::fs::symlink;

  let dir = crate::common::TempDir::new("append-policy");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed")).unwrap();
  std::fs::create_dir_all(root.join("secret")).unwrap();
  let allowed_dir = root.join("allowed");
  let secret_file = root.join("secret/marker.txt");
  std::fs::write(&secret_file, "secret").unwrap();
  symlink("../secret/marker.txt", allowed_dir.join("escape.txt")).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let escape_url = Url::from_file_path(allowed_dir.join("escape.txt")).unwrap();
  let err = scoped.append_file(escape_url, "pwned", WriteOptions::default()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "secret");
}

#[tokio::test]
async fn append_file_rejects_provider_without_append_capability() {
  struct NoAppendProvider;

  impl FsProvider for NoAppendProvider {
    fn capabilities(&self) -> cordis_fs::provider::Capabilities {
      cordis_fs::provider::Capabilities::default()
    }

    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { write: true, ..SupportedOps::default() }
    }

    fn write(&self, _url: Url, _body: ByteStream, _options: TransferOptions) -> BoxFuture<'_, FsResult<WriteResult>> {
      Box::pin(async { Ok(WriteResult::default()) })
    }
  }

  let fs = Fs::new();
  let _guard = fs.mount("noappend:", Arc::new(NoAppendProvider)).unwrap();
  let err = fs.append_file("noappend:///a.txt", "data", WriteOptions::default()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);
}
