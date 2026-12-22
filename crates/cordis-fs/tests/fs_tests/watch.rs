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
    assert_eq!(fs.debug_watcher_count(), 0);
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

    assert_eq!(fs.debug_watcher_count(), 1);

    // Drop without calling watcher.dispose()
    drop(watcher);

    assert!(
        weak.upgrade().is_none(),
        "Watcher Arc should be released immediately on drop (no Arc cycle)"
    );
    assert_eq!(
        fs.debug_watcher_count(),
        0,
        "FsState::watchers entry should be removed when Watcher drops"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "local")]
#[tokio::test]
async fn dropping_local_fs_watcher_without_dispose_stops_task_and_removes_entry_async() {
    use std::sync::atomic::AtomicBool;

    let dir = make_temp_watch_dir("drop-async");
    let fs = Fs::new();
    let _guard = fs
        .mount("file:", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();

    let url = url::Url::from_directory_path(&dir).unwrap();
    let watcher = fs.watch(url, WatchOptions::default()).unwrap();
    let ready = Arc::new(AtomicBool::new(false));
    let ready_cb = Arc::clone(&ready);
    let _unsub = watcher.on_ready(move || {
        ready_cb.store(true, Ordering::SeqCst);
    });

    // Wait briefly for background scan to finish and emit ready.
    for _ in 0..100 {
        if ready.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(ready.load(Ordering::SeqCst), "watcher should become ready");

    let weak = Arc::downgrade(&watcher);
    assert_eq!(fs.debug_watcher_count(), 1);

    // Drop without calling watcher.dispose()
    drop(watcher);

    // Give the async task a chance to observe shutdown if it was momentarily upgrading.
    for _ in 0..50 {
        if weak.upgrade().is_none() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    assert!(
        weak.upgrade().is_none(),
        "Watcher Arc should be released on drop under Tokio runtime"
    );
    assert_eq!(
        fs.debug_watcher_count(),
        0,
        "FsState::watchers entry should be removed when Watcher drops"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
