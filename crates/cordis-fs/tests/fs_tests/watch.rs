use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_fs::error::FsResult;
use cordis_fs::fs::Fs;
use cordis_fs::provider::{FsProvider, SupportedOps};
use cordis_fs::watcher::{WatchDisposer, WatchOptions, Watcher};

struct ClosingWatchProvider {
    disposed: Arc<AtomicUsize>,
}

impl FsProvider for ClosingWatchProvider {
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            watch: true,
            ..SupportedOps::default()
        }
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
    let _guard = fs
        .mount(
            "mock:///",
            Arc::new(ClosingWatchProvider {
                disposed: Arc::clone(&disposed),
            }),
        )
        .unwrap();

    let watcher = fs.watch("mock:///a.txt", WatchOptions::default()).unwrap();
    assert!(watcher.is_closed());
    assert_eq!(disposed.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "local")]
fn make_temp_watch_dir(label: &str) -> std::path::PathBuf {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-fs-watch-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap()
}

#[cfg(feature = "local")]
#[test]
fn dropping_local_fs_watcher_without_dispose_removes_registry_entry_sync() {
    let dir = make_temp_watch_dir("drop-sync");
    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    let url = url::Url::from_directory_path(&dir).unwrap();
    let watcher = fs.watch(url, WatchOptions::default()).unwrap();
    let weak = Arc::downgrade(&watcher);

    // Drop without calling watcher.dispose()
    drop(watcher);

    assert!(
        weak.upgrade().is_none(),
        "Watcher Arc should be released immediately on drop (no Arc cycle)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "local")]
#[tokio::test]
async fn dropping_local_fs_watcher_without_dispose_stops_task_and_removes_entry_async() {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    let dir = make_temp_watch_dir("drop-async");
    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    let url = url::Url::from_directory_path(&dir).unwrap();
    let watcher = fs.watch(url, WatchOptions::default()).unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
    let _unsub = watcher.on_ready(move || {
        if let Some(tx) = ready_cell.lock().unwrap().take() {
            let _ = tx.send(());
        }
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("timed out waiting for watcher on_ready")
        .expect("watcher on_ready channel");

    let weak = Arc::downgrade(&watcher);

    // Drop without calling watcher.dispose()
    drop(watcher);

    // Yield until any momentary background Weak::upgrade completes.
    let deadline = Instant::now() + Duration::from_secs(2);
    while weak.upgrade().is_some() && Instant::now() < deadline {
        tokio::task::yield_now().await;
    }

    assert!(
        weak.upgrade().is_none(),
        "Watcher Arc should be released on drop under Tokio runtime"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
