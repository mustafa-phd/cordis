use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::integrity::{Blake3Hash, IntegrityLedger, blake3_hash};
use cordis_core::lock::lock;
use cordis_core::{Context, EventKey, SyncMode};
use cordis_fs::{Fs, Watcher};
use cordis_spec::{ConfigValue, DiagnosticWarning};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::engine::ConfigEngine;
use crate::error::{IncludeError, IncludeErrorKind};
use crate::host::NativeSpecHost;
use crate::journal::{Conflict, JournalRecord, ParentTarget, merge_journal};
use crate::overlay::resolve_overlay_paths;
use crate::patch::PatchOptions;
use crate::tree::{ActiveTree, IncrementalOutcome};

/// Supported on-disk configuration file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Yaml,
    Json,
}

impl ConfigFormat {
    pub(crate) fn from_url(url: &Url) -> Result<Self, IncludeError> {
        let path = url.path();
        if path.ends_with(".yml") || path.ends_with(".yaml") {
            Ok(Self::Yaml)
        } else if path.ends_with(".json") {
            Ok(Self::Json)
        } else {
            Err(IncludeError::UnsupportedExtension(path.to_owned()))
        }
    }
}

/// Configuration options for [`Include`].
#[derive(Debug, Clone, Default)]
pub struct IncludeConfig {
    /// Path or URL of the configuration file, resolved against `Fs`.
    pub path: String,
    /// Optional mode name for Vite-style config overlays
    /// (`<stem>.local.<ext>`, `<stem>.<mode>.<ext>`, `<stem>.<mode>.local.<ext>`).
    pub mode: Option<String>,
    /// Optional initial declarations written to disk if the file does not yet exist.
    pub initial: Option<Vec<ConfigValue>>,
    /// Overlay patches applied on top of file declarations without modifying disk.
    pub patches: Vec<PatchOptions>,
    /// Whether to watch the file for external changes via [`cordis_fs::Watcher`].
    pub watch: bool,
    /// Optional explicit environment variable snapshot used for `${VAR}` interpolation.
    /// When `None`, `Include` snapshots the current process environment (`std::env::vars()`).
    pub env: Option<Arc<HashMap<String, String>>>,
}

impl IncludeConfig {
    /// Sets an explicit O(1) environment snapshot for `${VAR}` interpolation.
    #[must_use]
    pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
        self.env = Some(env);
        self
    }

    /// Sets an explicit environment snapshot by converting a `BTreeMap<String, String>`
    /// into an `Arc<HashMap<String, String>>` for O(1) lookup.
    #[must_use]
    pub fn with_env_btree(mut self, env: &BTreeMap<String, String>) -> Self {
        let map: HashMap<String, String> =
            env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        self.env = Some(Arc::new(map));
        self
    }
}

/// Structured diagnostic record for a declarative spec currently in [`cordis_core::FiberState::Pending`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpecDiagnostic {
    /// Declaration id from the config entry.
    pub id: String,
    /// Declared component/module name from the config entry.
    pub name: String,
    /// Component display name from the pending fiber.
    pub component: String,
    /// Required service tokens currently unavailable.
    pub missing: Vec<String>,
    /// Closest registered service names for missing tokens (Levenshtein <= 2).
    pub suggestions: BTreeMap<String, Vec<String>>,
    /// Detected circular dependency chain, if any.
    pub cycle: Option<Vec<String>>,
    /// Human-readable formatted details (`missing ...; dependency cycle: ...`).
    pub details: String,
}

/// Structured, `postcard`-serializable snapshot of the most recent [`Include`] error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludeErrorSnapshot {
    /// URL of the configuration file associated with this [`Include`] instance.
    pub url: String,
    /// Category of the underlying [`IncludeError`].
    pub kind: IncludeErrorKind,
    /// Human-readable error message.
    pub message: String,
    /// Monotonic 1-based error counter value when this error was recorded.
    pub count: u64,
}

/// Synchronous event emitted on [`Context`] whenever an [`Include`] flush or background
/// watch settlement fails.
pub struct IncludeErrorEvent;

impl EventKey for IncludeErrorEvent {
    const NAME: &'static str = "include/error";
    type Mode = SyncMode;
    type Payload = IncludeErrorSnapshot;
    type Output = ();
}

pub(crate) fn resolve_overlay_urls(
    base_url: &Url,
    mode: Option<&str>,
) -> Result<[Option<Url>; 3], IncludeError> {
    let paths = resolve_overlay_paths(base_url.path(), mode)
        .map_err(|err| IncludeError::InvalidConfig(err.to_string()))?;
    let mut urls: [Option<Url>; 3] = [None, None, None];
    for (idx, maybe_path) in paths.into_iter().enumerate() {
        if let Some(path) = maybe_path {
            let mut overlay_url = base_url.clone();
            overlay_url.set_path(&path);
            urls[idx] = Some(overlay_url);
        }
    }
    Ok(urls)
}

pub(crate) fn compute_composite_digest(
    base_digest: Blake3Hash,
    overlay_digests: &[Option<Blake3Hash>; 3],
) -> Blake3Hash {
    if overlay_digests.iter().all(Option::is_none) {
        return base_digest;
    }
    let mut buf = [0u8; 32 + 3 * 33];
    buf[..32].copy_from_slice(base_digest.as_bytes());
    for (idx, maybe_digest) in overlay_digests.iter().enumerate() {
        let offset = 32 + idx * 33;
        if let Some(digest) = maybe_digest {
            buf[offset] = 1;
            buf[offset + 1..offset + 33].copy_from_slice(digest.as_bytes());
        }
    }
    blake3_hash(&buf)
}

pub(crate) fn config_watched_names(
    base_url: &Url,
    overlay_urls: &[Option<Url>; 3],
) -> HashSet<String> {
    let mut names = HashSet::with_capacity(4);
    if let Some(name) = base_url.path().rsplit('/').next().filter(|s| !s.is_empty()) {
        names.insert(name.to_owned());
    }
    for overlay_url in overlay_urls.iter().flatten() {
        if let Some(name) = overlay_url
            .path()
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
        {
            names.insert(name.to_owned());
        }
    }
    names
}

pub(crate) struct IncludeInner {
    pub(crate) engine: ConfigEngine,
    pub(crate) host: NativeSpecHost,
    pub(crate) active_tree: ActiveTree,
    pub(crate) cached_content: Option<String>,
    pub(crate) cached_base_digest: Option<Blake3Hash>,
    pub(crate) cached_overlay_digests: [Option<Blake3Hash>; 3],
    pub(crate) cached_digest: Option<Blake3Hash>,
    pub(crate) cached_version: Option<String>,
    pub(crate) env_dirty: bool,
    pub(crate) ledger: IntegrityLedger,
    pub(crate) overlay_patches: Vec<PatchOptions>,
    pub(crate) programmatic_patches: Vec<PatchOptions>,
    pub(crate) conflicts: Vec<Conflict>,
    pub(crate) warnings: Vec<DiagnosticWarning>,
    pub(crate) last_error: Option<IncludeErrorSnapshot>,
    pub(crate) watcher: Option<Arc<Watcher>>,
    pub(crate) watch_unsub: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) watch_task: Option<tokio::task::JoinHandle<()>>,
    pub(crate) disposed: bool,
}

pub(crate) struct IncludeState {
    pub(crate) ctx: Context,
    pub(crate) fs: Fs,
    pub(crate) url: Url,
    pub(crate) overlay_urls: [Option<Url>; 3],
    pub(crate) format: ConfigFormat,
    pub(crate) dirty_read: AtomicBool,
    pub(crate) dirty_write: AtomicBool,
    pub(crate) stale_retries: AtomicU64,
    pub(crate) error_count: AtomicU64,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) watch_notify: Arc<tokio::sync::Notify>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) flush_lock: tokio::sync::Mutex<()>,
    pub(crate) inner: Mutex<IncludeInner>,
}

impl IncludeState {
    pub(crate) fn handle_spec_commit(&self, id: &str, next: &ConfigValue) {
        let changed = {
            let mut inner = lock(&self.inner);
            if inner.disposed || !inner.active_tree.contains(id) {
                return;
            }
            let Some(changes) = inner.active_tree.diff_entry_changes(id, next) else {
                return;
            };
            if changes.is_empty() {
                return;
            }
            let record = JournalRecord::Upsert {
                created: false,
                parent: ParentTarget::Unchanged,
                position: None,
                changes: changes.clone(),
            };
            merge_journal(inner.engine.journal_mut(), id, record);
            let outcome =
                inner
                    .active_tree
                    .apply_upsert(id, &changes, &ParentTarget::Unchanged, None);
            if let IncrementalOutcome::Applied { warnings, .. } = outcome {
                inner.warnings.extend(warnings);
            }
            true
        };
        if changed {
            self.dirty_write.store(true, Ordering::SeqCst);
        }
    }
}

impl Drop for IncludeState {
    fn drop(&mut self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.disposed = true;
        if let Some(unsub) = inner.watch_unsub.take() {
            unsub();
        }
        if let Some(watcher) = inner.watcher.take() {
            watcher.dispose();
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(task) = inner.watch_task.take() {
            task.abort();
        }
    }
}

/// Native Rust `Include` orchestrator backed by `crate::ConfigEngine`,
/// `cordis-fs::Fs`, `crate::group::Group`, and `cordis-core::Context`.
#[derive(Clone)]
pub struct Include {
    pub(crate) state: Arc<IncludeState>,
}

impl Include {
    /// Replaces the environment snapshot used for `${VAR}` interpolation and marks
    /// cached configuration digests stale so the next refresh re-interpolates.
    pub fn set_env(&self, env: Arc<HashMap<String, String>>) {
        let mut inner = lock(&self.state.inner);
        inner.engine.set_env(env);
        inner.env_dirty = true;
    }

    /// Returns a cloned `Arc` of the active environment snapshot used for `${VAR}` interpolation.
    #[must_use]
    pub fn env_snapshot(&self) -> Arc<HashMap<String, String>> {
        lock(&self.state.inner).engine.env_snapshot()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn watcher_handle(&self) -> Option<Arc<Watcher>> {
        lock(&self.state.inner).watcher.clone()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn locate_expr(
        &self,
        path: &[cordis_spec::PathSegment],
        expr: &str,
        offset: usize,
    ) -> Option<cordis_spec::value::SourceLocation> {
        lock(&self.state.inner)
            .engine
            .locate_expr(path, expr, offset)
    }

    #[doc(hidden)]
    #[must_use]
    pub fn engine_snapshot(
        &self,
    ) -> (Vec<ConfigValue>, Vec<PatchOptions>, crate::journal::Journal) {
        let inner = lock(&self.state.inner);
        (
            inner.engine.base_data().to_vec(),
            inner.engine.patches().to_vec(),
            inner.engine.journal().clone(),
        )
    }
}
