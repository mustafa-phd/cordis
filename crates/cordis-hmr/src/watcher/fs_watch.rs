use std::path::PathBuf;
use std::sync::Arc;

use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_wasm_host::WasmSignatureEnvelope;
use tokio::sync::mpsc;

use crate::protocol::{HmrError, ReloadEvent};

use super::debounce::run_debounce_loop;
use super::types::{WasmHmr, WatchBinding, canonicalize_best_effort};

impl WasmHmr {
    /// Watches a directory via [`cordis_fs::Fs::watch`] using [`WatchFilter::Patterns`]
    /// and spawns a debounced reload task for changed `.wasm` files.
    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        // Keep `debounce_ms` as `None` (default) so `HmrConfig::debounce` in
        // `run_debounce_loop` remains the single debounce window without double-debouncing.
        let options = WatchOptions {
            filter: Some(WatchFilter::Patterns(
                self.inner.config.watch_patterns.clone(),
            )),
            ..WatchOptions::default()
        };
        let (watcher, binding) = self.build_watch_binding(fs, dir, options)?;
        self.inner
            .dir_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(binding);
        Ok(watcher)
    }

    /// Watches a single `.wasm` file via [`cordis_fs::Fs::watch`] and spawns a debounced reload task.
    ///
    /// For local `file://` targets, watches the parent directory filtered to the target file name
    /// and its `.wasm.sig` sidecar so atomic file renames trigger reloads reliably. Virtual URLs
    /// (such as `mem://`) preserve direct `Fs::watch` behavior.
    ///
    /// Tracked in an O(1) `HashMap` keyed by canonical path so [`WasmHmr::unregister`] disposes
    /// the watcher and aborts its debounce task without leaking handles.
    pub fn watch_file(
        &self,
        fs: &Fs,
        file: impl Into<PathInput>,
    ) -> Result<Arc<Watcher>, HmrError> {
        let input = file.into();
        let resolved_url = fs.resolve(input.clone()).ok();

        if let Some(ref url) = resolved_url
            && url.scheme() == "file"
            && let Ok(raw_path) = url.to_file_path()
        {
            let canonical = canonicalize_best_effort(&raw_path);
            let mut parent_url = url.clone();
            if let Ok(mut segments) = parent_url.path_segments_mut() {
                segments.pop();
            }
            let watcher = fs.watch(PathInput::from(parent_url), WatchOptions::default())?;
            let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
            let watched_path = canonical.clone();
            let watched_sig_path = WasmSignatureEnvelope::sidecar_path_for(&canonical);
            let watched_name = canonical.file_name().map(std::ffi::OsStr::to_os_string);
            let watched_sig_name = watched_sig_path
                .file_name()
                .map(std::ffi::OsStr::to_os_string);

            let unsub = watcher.on_change(move |changed_url| {
                let matches = changed_url.to_file_path().ok().is_some_and(|changed| {
                    changed == watched_path
                        || changed == watched_sig_path
                        || (watched_name.is_some()
                            && changed.file_name() == watched_name.as_deref())
                        || (watched_sig_name.is_some()
                            && changed.file_name() == watched_sig_name.as_deref())
                });
                if matches {
                    let _ = tx.send(watched_path.clone());
                }
            });

            let weak_for_loop = Arc::downgrade(&self.inner);
            let debounce = self.inner.config.debounce;
            let task = tokio::spawn(async move {
                run_debounce_loop(weak_for_loop, rx, debounce).await;
            });

            let binding = WatchBinding {
                watcher: Arc::clone(&watcher),
                unsub: Some(unsub),
                task,
            };
            let mut prev = self
                .inner
                .file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(canonical, binding);
            if let Some(ref mut old) = prev {
                old.dispose();
            }
            return Ok(watcher);
        }

        let (watcher, binding) = self.build_watch_binding(fs, input, WatchOptions::default())?;
        let key = watcher
            .url()
            .to_file_path()
            .map(|p| canonicalize_best_effort(&p))
            .unwrap_or_else(|()| PathBuf::from(watcher.url().as_str()));
        let mut prev = self
            .inner
            .file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, binding);
        if let Some(ref mut old) = prev {
            old.dispose();
        }
        Ok(watcher)
    }

    fn build_watch_binding(
        &self,
        fs: &Fs,
        target: impl Into<PathInput>,
        options: WatchOptions,
    ) -> Result<(Arc<Watcher>, WatchBinding), HmrError> {
        let watcher = fs.watch(target, options)?;
        let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
        let weak_for_cb = Arc::downgrade(&self.inner);
        let unsub = watcher.on_change(move |url| {
            if url.scheme() == "file"
                && let Ok(path) = url.to_file_path()
            {
                let _ = tx.send(path);
                return;
            }
            if let Some(inner) = weak_for_cb.upgrade() {
                let hmr = WasmHmr { inner };
                let _ = hmr.emit_event(ReloadEvent::Skipped {
                    path: url.to_string(),
                    reason: format!("non-file:// watch URL ignored (scheme: {})", url.scheme()),
                });
            }
        });

        let weak_for_loop = Arc::downgrade(&self.inner);
        let debounce = self.inner.config.debounce;
        let task = tokio::spawn(async move {
            run_debounce_loop(weak_for_loop, rx, debounce).await;
        });

        let binding = WatchBinding {
            watcher: Arc::clone(&watcher),
            unsub: Some(unsub),
            task,
        };
        Ok((watcher, binding))
    }

    /// Disposes all active filesystem watchers and aborts background debounce tasks.
    pub fn dispose(&self) {
        let mut dir_watches = self
            .inner
            .dir_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for binding in dir_watches.iter_mut() {
            binding.dispose();
        }
        dir_watches.clear();

        let mut file_watches = self
            .inner
            .file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (_, mut binding) in file_watches.drain() {
            binding.dispose();
        }
    }
}
