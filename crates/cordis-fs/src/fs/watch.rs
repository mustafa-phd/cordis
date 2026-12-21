use std::sync::Arc;

use crate::error::{FsError, FsResult};
use crate::intercept::FsPermissionSet;
use crate::path::PathInput;
use crate::watcher::{WatchOptions, Watcher};

use super::mount::{FsOp, Mount};
#[cfg(not(target_arch = "wasm32"))]
use super::policy::canonicalize_local_watch_url;
use super::service::{Fs, FsState, WatchEntry};

impl Fs {
    pub(super) fn reroute_watchers(&self) {
        let mut to_dispose = Vec::new();
        let mut to_connect: Vec<(Arc<Watcher>, Mount)> = Vec::new();
        {
            let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let FsState {
                mounts, watchers, ..
            } = &mut *state;
            watchers.retain(|_, entry| {
                let Some(watcher) = entry.watcher.upgrade() else {
                    return false;
                };
                if watcher.is_closed() {
                    return false;
                }
                let matched = mounts.match_url(watcher.url());
                let new_id = matched.as_ref().map(|m| m.id);
                if new_id == entry.mount_id {
                    return true;
                }
                if let Some(old_disposer) = watcher.set_disposer(None) {
                    to_dispose.push(old_disposer);
                }
                entry.mount_id = new_id;
                if let Some(mount) = matched {
                    to_connect.push((watcher, mount));
                }
                true
            });
        }
        for dispose in to_dispose {
            dispose();
        }
        for (watcher, mount) in to_connect {
            if watcher.is_closed() {
                continue;
            }
            if let Err(err) = mount.require_op(FsOp::Watch, watcher.url()) {
                watcher.emit_error(err);
                continue;
            }
            match mount.provider.watch(Arc::clone(&watcher)) {
                Ok(disposer) => {
                    if let Some(d) = watcher.set_disposer(Some(disposer)) {
                        d();
                    }
                }
                Err(err) => watcher.emit_error(err),
            }
        }
    }

    /// Start watching `path` with `options`.
    pub fn watch(
        &self,
        path: impl Into<PathInput>,
        options: WatchOptions,
    ) -> FsResult<Arc<Watcher>> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WATCH, "watch")?;
        #[cfg(not(target_arch = "wasm32"))]
        let (url, canonicalized_native_file) = if self.policy.is_some() && url.scheme() == "file" {
            let canonical = canonicalize_local_watch_url(&url)?;
            self.check_policy(&canonical, FsPermissionSet::WATCH, "watch")?;
            (canonical, true)
        } else {
            (url, false)
        };
        #[cfg(target_arch = "wasm32")]
        let canonicalized_native_file = false;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Watch, &url)?;
        let url = if self.policy.is_some() && !canonicalized_native_file {
            let ops = mount.provider.supported_ops();
            if ops.realpath || ops.symlink {
                let Some(resolved) = mount.provider.resolve_watch_url(&url) else {
                    return Err(FsError::intercept_denied(
                        Some(url.clone()),
                        format!(
                            "intercept policy denied watch() for {url}: provider supports symlinks without resolve_watch_url()"
                        ),
                    ));
                };
                let canonical = resolved?;
                self.check_policy(&canonical, FsPermissionSet::WATCH, "watch")?;
                canonical
            } else {
                url
            }
        } else {
            url
        };
        let watcher = Arc::new(Watcher::new(url, options).with_policy(self.policy.clone()));
        let disposer = mount.provider.watch(Arc::clone(&watcher))?;
        if let Some(d) = watcher.set_disposer(Some(disposer)) {
            d();
            return Ok(watcher);
        }
        let watcher_id = {
            let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let id = state.next_watcher_id;
            state.next_watcher_id = state.next_watcher_id.wrapping_add(1);
            state.watchers.insert(
                id,
                WatchEntry {
                    watcher: Arc::downgrade(&watcher),
                    mount_id: Some(mount.id),
                },
            );
            id
        };
        let weak_inner = Arc::downgrade(&self.inner);
        if let Some(unreg) = watcher.set_unregister(Some(Box::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                let mut state = inner.state.write().unwrap_or_else(|e| e.into_inner());
                state.watchers.remove(&watcher_id);
            }
        }))) {
            unreg();
        }
        Ok(watcher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::provider::{FsProvider, SupportedOps};
    use crate::watcher::WatchDisposer;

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

        let state = fs.inner.state.read().unwrap_or_else(|e| e.into_inner());
        assert!(state.watchers.is_empty());
    }

    #[cfg(not(target_arch = "wasm32"))]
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

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn dropping_local_fs_watcher_without_dispose_removes_registry_entry_sync() {
        let dir = make_temp_watch_dir("drop-sync");
        let fs = Fs::new();
        let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();

        let url = url::Url::from_directory_path(&dir).unwrap();
        let watcher = fs.watch(url, WatchOptions::default()).unwrap();
        let weak = Arc::downgrade(&watcher);

        {
            let state = fs.inner.state.read().unwrap_or_else(|e| e.into_inner());
            assert_eq!(state.watchers.len(), 1);
        }

        // Drop without calling watcher.dispose()
        drop(watcher);

        assert!(
            weak.upgrade().is_none(),
            "Watcher Arc should be released immediately on drop (no Arc cycle)"
        );
        let state = fs.inner.state.read().unwrap_or_else(|e| e.into_inner());
        assert!(
            state.watchers.is_empty(),
            "FsState::watchers entry should be removed when Watcher drops"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn dropping_local_fs_watcher_without_dispose_stops_task_and_removes_entry_async() {
        use std::sync::atomic::AtomicBool;

        let dir = make_temp_watch_dir("drop-async");
        let fs = Fs::new();
        let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();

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
        {
            let state = fs.inner.state.read().unwrap_or_else(|e| e.into_inner());
            assert_eq!(state.watchers.len(), 1);
        }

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
        let state = fs.inner.state.read().unwrap_or_else(|e| e.into_inner());
        assert!(
            state.watchers.is_empty(),
            "FsState::watchers entry should be removed when Watcher drops"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
