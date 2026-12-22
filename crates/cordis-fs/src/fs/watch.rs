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

    #[doc(hidden)]
    pub fn debug_watcher_count(&self) -> usize {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .watchers
            .len()
    }
}
