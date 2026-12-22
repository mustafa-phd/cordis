use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_package_wasm::WasmSignatureEnvelope;
use tokio::sync::mpsc;

use crate::protocol::{HmrError, ReloadEvent, is_wasm_path};

use super::debounce::run_debounce_loop;
use super::types::{
    DirWatchEntry, SharedDebounce, SharedFileWatches, WasmHmr, WatchBinding,
    canonicalize_best_effort,
};

impl WasmHmr {
    /// Watches a directory via [`cordis_fs::Fs::watch`] using [`WatchFilter::Patterns`]
    /// and spawns a debounced reload task for changed `.wasm` files and `.wasm.sig` sidecars.
    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        // Keep `debounce_ms` as `None` (default) so `HmrConfig::debounce` in
        // `run_debounce_loop` remains the single debounce window without double-debouncing.
        let patterns = expand_watch_patterns(&self.inner.config.watch_patterns);
        let options = WatchOptions {
            filter: Some(WatchFilter::Patterns(patterns)),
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

    /// Watches a single `.wasm` file via [`cordis_fs::Fs::watch`].
    ///
    /// For local `file://` targets, shares one parent directory watcher per canonical parent
    /// directory, dispatches `<name>.wasm` and `<name>.wasm.sig` filenames in O(1) time via a
    /// `HashMap`, and routes matched changes into one shared debounce loop on [`WasmHmr`].
    /// Virtual URLs (such as `mem://`) preserve direct `Fs::watch` behavior.
    ///
    /// Calling [`WasmHmr::unregister`] removes the file and its `.wasm.sig` sidecar in O(1) time
    /// and disposes the shared directory watcher when the last file in that directory leaves.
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
            let parent_dir = canonical_parent_dir(&canonical);
            let (wasm_name, sig_name) = watched_file_names(&canonical);

            // Fast path: reuse existing shared watcher for this canonical parent directory.
            let initial_dispose_epoch = {
                let mut stale_dir: Option<DirWatchEntry> = None;
                let (existing_watcher, dispose_epoch) = {
                    let mut shared = self
                        .inner
                        .shared_file_watches
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = shared.dirs.get_mut(&parent_dir) {
                        insert_entry_names(
                            entry,
                            &canonical,
                            wasm_name.as_ref(),
                            sig_name.as_ref(),
                        );
                        let watcher = Arc::clone(&entry.watcher);
                        if let Some(old_parent) = shared
                            .file_parents
                            .insert(canonical.clone(), parent_dir.clone())
                            && old_parent != parent_dir
                        {
                            stale_dir = remove_from_dir_entry(&mut shared, &old_parent, &canonical);
                        }
                        (Some(watcher), shared.dispose_epoch)
                    } else {
                        (None, shared.dispose_epoch)
                    }
                };
                if let Some(mut old_dir) = stale_dir {
                    old_dir.dispose();
                }
                if let Some(watcher) = existing_watcher {
                    let _ = self.ensure_shared_debounce();
                    return Ok(watcher);
                }
                dispose_epoch
            };

            // Slow path: invoke `fs.watch` WITHOUT holding `shared_file_watches` lock.
            let _ = self.ensure_shared_debounce();
            let parent_url = fs.resolve_from(
                PathInput::from(parent_dir.to_string_lossy().into_owned()),
                Some(url),
            )?;
            let watcher = fs.watch(PathInput::from(parent_url), WatchOptions::default())?;

            let watched_names = Arc::new(Mutex::new(HashMap::with_capacity(2)));
            {
                let mut names = watched_names.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref name) = wasm_name {
                    names.insert(name.clone(), canonical.clone());
                }
                if let Some(ref name) = sig_name {
                    names.insert(name.clone(), canonical.clone());
                }
            }

            let names_for_cb = Arc::clone(&watched_names);
            let weak_for_cb = Arc::downgrade(&self.inner);
            let unsub = watcher.on_change(move |changed_url| {
                let Some(file_name) = changed_url
                    .to_file_path()
                    .ok()
                    .and_then(|p| p.file_name().map(OsStr::to_os_string))
                else {
                    return;
                };
                let target_canonical = {
                    let names = names_for_cb.lock().unwrap_or_else(|e| e.into_inner());
                    names.get(&file_name).cloned()
                };
                if let Some(target_canonical) = target_canonical
                    && let Some(inner) = weak_for_cb.upgrade()
                {
                    let hmr = WasmHmr { inner };
                    hmr.send_shared_debounce(target_canonical);
                }
            });

            // Re-acquire lock and double-check in case another thread raced on the same directory
            // or `dispose()` ran concurrently while `fs.watch` was in flight.
            let mut redundant_dir: Option<DirWatchEntry> = None;
            let mut stale_dir: Option<DirWatchEntry> = None;
            let result_watcher = {
                let mut shared = self
                    .inner
                    .shared_file_watches
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if shared.dispose_epoch != initial_dispose_epoch {
                    let returned = Arc::clone(&watcher);
                    redundant_dir = Some(DirWatchEntry {
                        watcher,
                        unsub: Some(unsub),
                        watched_names,
                        watched_plugins: HashSet::new(),
                    });
                    returned
                } else if let Some(existing) = shared.dirs.get_mut(&parent_dir) {
                    insert_entry_names(existing, &canonical, wasm_name.as_ref(), sig_name.as_ref());
                    let existing_watcher = Arc::clone(&existing.watcher);
                    if let Some(old_parent) = shared
                        .file_parents
                        .insert(canonical.clone(), parent_dir.clone())
                        && old_parent != parent_dir
                    {
                        stale_dir = remove_from_dir_entry(&mut shared, &old_parent, &canonical);
                    }
                    redundant_dir = Some(DirWatchEntry {
                        watcher,
                        unsub: Some(unsub),
                        watched_names,
                        watched_plugins: HashSet::new(),
                    });
                    existing_watcher
                } else {
                    let mut watched_plugins = HashSet::with_capacity(1);
                    watched_plugins.insert(canonical.clone());
                    let returned = Arc::clone(&watcher);
                    shared.dirs.insert(
                        parent_dir.clone(),
                        DirWatchEntry {
                            watcher,
                            unsub: Some(unsub),
                            watched_names,
                            watched_plugins,
                        },
                    );
                    if let Some(old_parent) = shared
                        .file_parents
                        .insert(canonical.clone(), parent_dir.clone())
                        && old_parent != parent_dir
                    {
                        stale_dir = remove_from_dir_entry(&mut shared, &old_parent, &canonical);
                    }
                    returned
                }
            };

            // Dispose outside all locks to prevent lock inversion.
            if let Some(mut dup) = redundant_dir {
                dup.dispose();
            }
            if let Some(mut old_dir) = stale_dir {
                old_dir.dispose();
            }
            return Ok(result_watcher);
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

    pub(super) fn unwatch_local_file(&self, path: &Path, canonical_key: Option<&Path>) -> bool {
        let (removed, disposed_dir) = {
            let mut shared = self
                .inner
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let removed_entry = if let Some(parent_dir) = shared.file_parents.remove(path) {
                Some((path.to_path_buf(), parent_dir))
            } else if let Some(canon) = canonical_key {
                shared
                    .file_parents
                    .remove(canon)
                    .map(|parent_dir| (canon.to_path_buf(), parent_dir))
            } else {
                None
            };

            if let Some((watched_path, parent_dir)) = removed_entry {
                let empty_dir = remove_from_dir_entry(&mut shared, &parent_dir, &watched_path);
                (true, empty_dir)
            } else {
                (false, None)
            }
        };

        // Dispose outside `shared_file_watches` lock to prevent lock inversion.
        if let Some(mut entry) = disposed_dir {
            entry.dispose();
        }
        removed
    }

    fn send_shared_debounce(&self, path: PathBuf) {
        let existing_tx = {
            let slot = self
                .inner
                .shared_debounce
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            slot.as_ref()
                .filter(|d| !d.task.is_finished() && !d.tx.is_closed())
                .map(|d| d.tx.clone())
        };
        if let Some(tx) = existing_tx
            && tx.send(path.clone()).is_ok()
        {
            return;
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            let tx = self.ensure_shared_debounce();
            let _ = tx.send(path);
        }
    }

    fn ensure_shared_debounce(&self) -> mpsc::UnboundedSender<PathBuf> {
        let mut slot = self
            .inner
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref existing) = *slot
            && !existing.task.is_finished()
            && !existing.tx.is_closed()
        {
            return existing.tx.clone();
        }
        let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
        let weak_for_loop = Arc::downgrade(&self.inner);
        let debounce = self.inner.config.debounce;
        let task = tokio::spawn(async move {
            run_debounce_loop(weak_for_loop, rx, debounce).await;
        });
        let sender = tx.clone();
        *slot = Some(SharedDebounce { tx, task });
        sender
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
                let normalized = normalize_watched_path(path);
                let _ = tx.send(normalized);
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
        let dir_watches: Vec<WatchBinding> = {
            let mut guard = self
                .inner
                .dir_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for mut binding in dir_watches {
            binding.dispose();
        }

        let shared_dirs: Vec<DirWatchEntry> = {
            let mut guard = self
                .inner
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.dispose_epoch = guard.dispose_epoch.wrapping_add(1);
            guard.file_parents.clear();
            guard.dirs.drain().map(|(_, entry)| entry).collect()
        };
        for mut entry in shared_dirs {
            entry.dispose();
        }

        let debounce = self
            .inner
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(d) = debounce {
            d.task.abort();
        }

        let file_watches: Vec<WatchBinding> = {
            let mut guard = self
                .inner
                .file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, binding)| binding).collect()
        };
        for mut binding in file_watches {
            binding.dispose();
        }
    }
}

fn expand_watch_patterns(patterns: &[String]) -> Vec<String> {
    let mut expanded = Vec::with_capacity(patterns.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(patterns.len());
    for pattern in patterns {
        if seen.insert(pattern.clone()) {
            expanded.push(pattern.clone());
        }
        let bytes = pattern.as_bytes();
        if bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".wasm") {
            let mut sidecar = String::with_capacity(pattern.len() + 4);
            sidecar.push_str(pattern);
            sidecar.push_str(".sig");
            if seen.insert(sidecar.clone()) {
                expanded.push(sidecar);
            }
        }
    }
    expanded
}

fn strip_wasm_sig_sidecar(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?.to_str()?;
    let bytes = file_name.as_bytes();
    if bytes.len() <= 4 || !bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".sig") {
        return None;
    }
    let stem = &file_name[..file_name.len() - 4];
    if !is_wasm_path(stem) {
        return None;
    }
    Some(path.with_file_name(stem))
}

fn normalize_watched_path(path: PathBuf) -> PathBuf {
    let target = strip_wasm_sig_sidecar(&path).unwrap_or(path);
    canonicalize_best_effort(&target)
}

fn canonical_parent_dir(canonical_file: &Path) -> PathBuf {
    let parent = canonical_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    canonicalize_best_effort(parent)
}

fn watched_file_names(canonical_file: &Path) -> (Option<OsString>, Option<OsString>) {
    let wasm_name = canonical_file.file_name().map(OsStr::to_os_string);
    let sig_name = WasmSignatureEnvelope::sidecar_path_for(canonical_file)
        .file_name()
        .map(OsStr::to_os_string);
    (wasm_name, sig_name)
}

fn insert_entry_names(
    entry: &mut DirWatchEntry,
    canonical: &Path,
    wasm_name: Option<&OsString>,
    sig_name: Option<&OsString>,
) {
    let mut names = entry
        .watched_names
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(name) = wasm_name {
        names.insert(name.clone(), canonical.to_path_buf());
    }
    if let Some(name) = sig_name {
        names.insert(name.clone(), canonical.to_path_buf());
    }
    entry.watched_plugins.insert(canonical.to_path_buf());
}

fn remove_from_dir_entry(
    shared: &mut SharedFileWatches,
    parent_dir: &Path,
    canonical_file: &Path,
) -> Option<DirWatchEntry> {
    let (wasm_name, sig_name) = watched_file_names(canonical_file);
    let should_remove = if let Some(entry) = shared.dirs.get_mut(parent_dir) {
        entry.watched_plugins.remove(canonical_file);
        let mut names = entry
            .watched_names
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref name) = wasm_name
            && names.get(name).is_some_and(|p| p == canonical_file)
        {
            names.remove(name);
        }
        if let Some(ref name) = sig_name
            && names.get(name).is_some_and(|p| p == canonical_file)
        {
            names.remove(name);
        }
        entry.watched_plugins.is_empty()
    } else {
        false
    };

    if should_remove {
        shared.dirs.remove(parent_dir)
    } else {
        None
    }
}

impl WasmHmr {
    #[doc(hidden)]
    pub fn debug_shared_watch_state(&self) -> (usize, usize, u64, bool) {
        let shared = self
            .inner
            .shared_file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let has_debounce = self
            .inner
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        (
            shared.dirs.len(),
            shared.file_parents.len(),
            shared.dispose_epoch,
            has_debounce,
        )
    }

    #[doc(hidden)]
    pub fn abort_shared_debounce_for_test(&self) {
        if let Some(old_debounce) = self
            .inner
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            old_debounce.task.abort();
        }
    }
}
