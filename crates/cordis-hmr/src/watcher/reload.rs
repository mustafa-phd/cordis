use std::collections::HashMap;
use std::path::{Path, PathBuf};

use cordis_core::integrity::Blake3Hash;
use cordis_core::{Component, Fiber, FiberSnapshot};
use cordis_package_wasm::{CompiledWasmPlugin, WasmPluginObserver};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};

use crate::protocol::{
    ReloadError, ReloadErrorPhase, ReloadEvent, is_forbidden_native_extension, is_wasm_path,
};

use super::types::{WasmHmr, WatchedPlugin};

pub(crate) const SKIP_REASON_DIGEST_UNCHANGED: &str = "artifact digest unchanged";

enum PreparedReload {
    Immediate(ReloadEvent),
    Ready {
        canonical_str: String,
        entry: Box<WatchedPlugin>,
        compiled: CompiledWasmPlugin,
    },
}

struct BatchCandidate {
    idx: usize,
    canonical_str: String,
    current: WatchedPlugin,
    plugin_name: String,
    new_digest: Blake3Hash,
    next_observer: Option<WasmPluginObserver>,
    new_component: Component,
}

impl WasmHmr {
    /// Reloads a single `.wasm` path inside a serialized reload transaction.
    ///
    /// - Rejects forbidden native addon extensions and non-`.wasm` paths with [`ReloadEvent::Skipped`].
    /// - Reads and compiles asynchronously via [`WasmPluginLoader::compile_file_with_manifest_async`]
    ///   before atomically validating and swapping fibers via `ComponentRegistry::try_replace_batch`.
    /// - If compilation, manifest validation, cycle detection, or fiber settlement fails, keeps
    ///   the running plugin active and emits [`ReloadEvent::Failed`] with structured [`ReloadError`].
    pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
        let _guard = self.inner.reload_lock.lock().await;
        let mut events = self
            .reload_batch_locked(vec![path.as_ref().to_path_buf()], false)
            .await;
        events
            .pop()
            .expect("single-path reload batch must produce one event")
    }

    /// Reloads the specified paths (or all registered plugins if `paths` is empty) using
    /// bounded parallel manifest-enforced compilation and atomic batch cycle validation
    /// inside a serialized reload transaction.
    pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
        let _guard = self.inner.reload_lock.lock().await;
        let targets: Vec<PathBuf> = if paths.is_empty() {
            self.watched_paths()
        } else {
            paths.iter().map(PathBuf::from).collect()
        };
        self.reload_batch_locked(targets, false).await
    }

    pub(super) async fn reload_batch_locked(
        &self,
        targets: Vec<PathBuf>,
        skip_unchanged: bool,
    ) -> Vec<ReloadEvent> {
        if targets.is_empty() {
            return Vec::new();
        }

        let total = targets.len();
        let concurrency = reload_concurrency();

        // Phase 1: Bounded-parallel preparation (async canonicalize, registry lookup, BLAKE3 digest pre-check, manifest-enforced compile).
        let mut prepared: Vec<(usize, PreparedReload)> =
            stream::iter(targets.into_iter().enumerate())
                .map(|(idx, raw_path)| async move {
                    let outcome = self.prepare_reload(raw_path, skip_unchanged).await;
                    (idx, outcome)
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;

        // Phase 2: Sort by original input order, deduplicate repeated canonical paths in O(1),
        // and build manifest-bound components before atomic `try_replace_batch`.
        prepared.sort_by_key(|(idx, _)| *idx);

        let mut outcomes: Vec<Option<ReloadEvent>> = vec![None; total];
        let mut ready_by_path: HashMap<PathBuf, usize> = HashMap::new();
        let mut ready_items: Vec<(usize, String, Box<WatchedPlugin>, CompiledWasmPlugin)> =
            Vec::new();

        for (idx, item) in prepared {
            match item {
                PreparedReload::Immediate(event) => {
                    outcomes[idx] = Some(event);
                }
                PreparedReload::Ready {
                    canonical_str,
                    entry,
                    compiled,
                } => {
                    if let Some(&prev_ready_pos) = ready_by_path.get(&entry.path) {
                        let prev_idx = ready_items[prev_ready_pos].0;
                        outcomes[prev_idx] = Some(ReloadEvent::Skipped {
                            path: canonical_str.clone(),
                            reason: "duplicate path coalesced in reload batch".to_owned(),
                        });
                        ready_items[prev_ready_pos] = (idx, canonical_str, entry, compiled);
                    } else {
                        ready_by_path.insert(entry.path.clone(), ready_items.len());
                        ready_items.push((idx, canonical_str, entry, compiled));
                    }
                }
            }
        }

        let mut candidates: Vec<BatchCandidate> = Vec::with_capacity(ready_items.len());
        for (idx, canonical_str, entry, compiled) in ready_items {
            let current = {
                let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
                plugins.get(&entry.path).cloned()
            };
            let Some(current) = current else {
                outcomes[idx] = Some(ReloadEvent::Skipped {
                    path: canonical_str,
                    reason: "plugin path is not registered".to_owned(),
                });
                continue;
            };

            let plugin_name = if current.manifest.name.trim().is_empty() {
                compiled.name().to_owned()
            } else {
                current.manifest.name.clone()
            };
            let new_digest = compiled.digest();
            if skip_unchanged && current.digest != Blake3Hash::ZERO && current.digest == new_digest
            {
                outcomes[idx] = Some(ReloadEvent::Skipped {
                    path: canonical_str,
                    reason: "artifact digest unchanged".to_owned(),
                });
                continue;
            }
            let next_observer = current.observer.as_ref().map(|_| WasmPluginObserver::new());

            match self.inner.loader.into_component_with_manifest(
                compiled,
                &current.manifest,
                next_observer.clone(),
            ) {
                Ok(new_component) => {
                    candidates.push(BatchCandidate {
                        idx,
                        canonical_str,
                        current,
                        plugin_name,
                        new_digest,
                        next_observer,
                        new_component,
                    });
                }
                Err(err) => {
                    outcomes[idx] = Some(ReloadEvent::Failed {
                        path: canonical_str.clone(),
                        error: ReloadError {
                            phase: ReloadErrorPhase::Compile,
                            plugin_name,
                            path: canonical_str,
                            message: err.to_string(),
                            fiber_ids: Vec::new(),
                        },
                    });
                }
            }
        }

        if !candidates.is_empty() {
            let pairs: Vec<(Component, Component)> = candidates
                .iter()
                .map(|c| (c.current.component.clone(), c.new_component.clone()))
                .collect();

            match self.inner.ctx.components().try_replace_batch(pairs) {
                Err(err) => {
                    // Atomic cycle rejection: no live fibers were unloaded or replaced.
                    let msg = err.to_string();
                    for cand in candidates {
                        outcomes[cand.idx] = Some(ReloadEvent::Failed {
                            path: cand.canonical_str.clone(),
                            error: ReloadError {
                                phase: ReloadErrorPhase::Compile,
                                plugin_name: cand.plugin_name,
                                path: cand.canonical_str,
                                message: msg.clone(),
                                fiber_ids: Vec::new(),
                            },
                        });
                    }
                }
                Ok(_) => {
                    // Collect each candidate's active fibers in O(1) per component and settle concurrently.
                    let candidate_fibers: Vec<Vec<Fiber>> = candidates
                        .iter()
                        .map(|cand| {
                            self.inner
                                .ctx
                                .components()
                                .get(&cand.new_component)
                                .map(|rt| rt.fibers())
                                .unwrap_or_default()
                        })
                        .collect();

                    let all_snapshots: Vec<Vec<FiberSnapshot>> = join_all(
                        candidate_fibers
                            .iter()
                            .map(|fibers| join_all(fibers.iter().map(|fiber| fiber.settle()))),
                    )
                    .await;

                    for ((cand, fibers), snapshots) in candidates
                        .into_iter()
                        .zip(candidate_fibers)
                        .zip(all_snapshots)
                    {
                        let mut settle_failures: Vec<String> = Vec::new();
                        let mut failed_fiber_ids: Vec<u64> = Vec::new();

                        for (fiber, snapshot) in fibers.iter().zip(snapshots) {
                            match snapshot {
                                FiberSnapshot::Active => {}
                                FiberSnapshot::Failed { reason } => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} failed to settle after reload: {reason}",
                                        fiber.id()
                                    ));
                                }
                                FiberSnapshot::Pending { missing } => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} remained pending after reload (missing: {})",
                                        fiber.id(),
                                        missing.join(", ")
                                    ));
                                }
                                FiberSnapshot::Disposed => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} was disposed during reload",
                                        fiber.id()
                                    ));
                                }
                                other => {
                                    failed_fiber_ids.push(fiber.id());
                                    settle_failures.push(format!(
                                        "fiber #{} settled to unexpected state: {other:?}",
                                        fiber.id()
                                    ));
                                }
                            }
                        }

                        if !settle_failures.is_empty() {
                            // Transactional rollback for this plugin: restore previous working
                            // component and settle restored fibers without mutating slot state.
                            let restored_fibers = self
                                .inner
                                .ctx
                                .components()
                                .replace(&cand.new_component, cand.current.component.clone());
                            let _ =
                                join_all(restored_fibers.iter().map(|fiber| fiber.settle())).await;
                            outcomes[cand.idx] = Some(ReloadEvent::Failed {
                                path: cand.canonical_str.clone(),
                                error: ReloadError {
                                    phase: ReloadErrorPhase::SettleRollback,
                                    plugin_name: cand.plugin_name,
                                    path: cand.canonical_str,
                                    message: settle_failures.join("; "),
                                    fiber_ids: failed_fiber_ids,
                                },
                            });
                            continue;
                        }

                        let prev_digest = cand.current.digest;
                        {
                            let mut plugins =
                                self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(slot) = plugins.get_mut(&cand.current.path) {
                                slot.component = cand.new_component;
                                slot.observer = cand.next_observer;
                                slot.digest = cand.new_digest;
                            }
                        }
                        {
                            let mut ledger =
                                self.inner.ledger.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = ledger.append_postcard(
                                "hmr.reload",
                                &(cand.canonical_str.as_str(), prev_digest, cand.new_digest),
                            );
                        }

                        outcomes[cand.idx] = Some(ReloadEvent::Reloaded {
                            path: cand.canonical_str,
                            plugin_name: cand.plugin_name,
                            replaced_fibers: fibers.len(),
                        });
                    }
                }
            }
        }

        let mut results = Vec::with_capacity(total);
        for event in outcomes.into_iter().flatten() {
            results.push(self.emit_event(event));
        }
        results
    }

    async fn prepare_reload(&self, raw_path: PathBuf, skip_unchanged: bool) -> PreparedReload {
        let display_path = raw_path.to_string_lossy().into_owned();
        if is_forbidden_native_extension(&display_path) {
            return PreparedReload::Immediate(ReloadEvent::Skipped {
                path: display_path,
                reason: "forbidden native addon extension rejected".to_owned(),
            });
        }
        if !is_wasm_path(&display_path) {
            return PreparedReload::Immediate(ReloadEvent::Skipped {
                path: display_path,
                reason: "non-.wasm file ignored".to_owned(),
            });
        }

        let direct = {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            plugins.get(&raw_path).cloned()
        };

        let (entry, canonical_str) = if let Some(entry) = direct {
            let canonical_str = entry.path.to_string_lossy().into_owned();
            (entry, canonical_str)
        } else {
            let canonical = tokio::fs::canonicalize(&raw_path)
                .await
                .unwrap_or_else(|_| raw_path.clone());
            let canonical_str = canonical.to_string_lossy().into_owned();

            let existing = {
                let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
                plugins.get(&canonical).cloned()
            };

            let Some(entry) = existing else {
                return PreparedReload::Immediate(ReloadEvent::Skipped {
                    path: canonical_str,
                    reason: "plugin path is not registered".to_owned(),
                });
            };
            (entry, canonical_str)
        };

        let plugin_name = if entry.manifest.name.trim().is_empty() {
            entry
                .path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("wasm-plugin")
                .to_owned()
        } else {
            entry.manifest.name.clone()
        };

        let skip_if_digest = if skip_unchanged && entry.digest != Blake3Hash::ZERO {
            Some(entry.digest)
        } else {
            None
        };

        // Pre-check BLAKE3 digest and compile asynchronously with mandatory manifest validation
        // BEFORE touching live fibers.
        match self
            .inner
            .loader
            .compile_file_with_manifest_if_changed_async(
                &entry.path,
                &entry.manifest,
                skip_if_digest,
            )
            .await
        {
            Ok(Some(compiled)) => PreparedReload::Ready {
                canonical_str,
                entry: Box::new(entry),
                compiled,
            },
            Ok(None) => PreparedReload::Immediate(ReloadEvent::Skipped {
                path: canonical_str,
                reason: SKIP_REASON_DIGEST_UNCHANGED.to_owned(),
            }),
            Err(err) => PreparedReload::Immediate(ReloadEvent::Failed {
                path: canonical_str.clone(),
                error: ReloadError {
                    phase: ReloadErrorPhase::Compile,
                    plugin_name,
                    path: canonical_str,
                    message: err.to_string(),
                    fiber_ids: Vec::new(),
                },
            }),
        }
    }
}

fn reload_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1)
}

impl WasmHmr {
    #[doc(hidden)]
    pub async fn reload_batch_with_skip(
        &self,
        paths: Vec<PathBuf>,
        skip_unchanged: bool,
    ) -> Vec<ReloadEvent> {
        let _guard = self.inner.reload_lock.lock().await;
        self.reload_batch_locked(paths, skip_unchanged).await
    }
}
