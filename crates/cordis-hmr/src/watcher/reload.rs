use std::collections::HashMap;
use std::path::{Path, PathBuf};

use cordis_core::integrity::Blake3Hash;
use cordis_core::{Component, Fiber, FiberSnapshot};
use cordis_wasm_host::{CompiledWasmPlugin, WasmPluginObserver};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};

use crate::protocol::{
    ReloadError, ReloadErrorPhase, ReloadEvent, is_forbidden_native_extension, is_wasm_path,
};

use super::types::{WasmHmr, WatchedPlugin};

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
                reason: "artifact digest unchanged".to_owned(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
    use cordis_core::{Context, FiberOptions, FiberSnapshot, Inject};
    use cordis_wasm_host::{
        WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmSignatureEnvelope,
        WasmTrustStore,
    };
    use std::sync::Arc;

    fn minimal_component_wasm(tag: u8) -> Vec<u8> {
        let wat = format!(
            r#"
(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const {tag}))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "init") (memory $mem) (realloc $realloc)))
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $dispose (result (result (error string)))
    (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $lc
    (export "init" (func $init))
    (export "on-event" (func $on_event))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lc))
)
"#
        );
        wat::parse_str(&wat).expect("valid minimal component WAT")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_batch_locked_precheck_preserves_order_skips_unchanged_and_reloads_zero_digest()
    {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("cordis-hmr-reload-precheck-{pid}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let kp = MlDsa65Keypair::generate().unwrap();
        let mut store = WasmTrustStore::new();
        store.insert(kp.public_key().clone());

        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_store(store);
        let ctx = Context::new();
        let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());

        let names = ["alpha", "beta", "gamma", "delta"];
        let mut paths = Vec::new();
        let mut canonicals = Vec::new();
        let mut fibers = Vec::new();

        for (idx, name) in names.iter().enumerate() {
            let path = dir.join(format!("{name}.wasm"));
            let sig_path = WasmSignatureEnvelope::sidecar_path_for(&path);
            let bytes = minimal_component_wasm((idx as u8) + 1);
            let digest = blake3_hash(&bytes);
            let env =
                WasmSignatureEnvelope::sign(kp.secret_key(), &bytes, Some((*name).to_owned()))
                    .unwrap();
            std::fs::write(&path, &bytes).unwrap();
            std::fs::write(&sig_path, env.to_postcard().unwrap()).unwrap();

            let compiled = loader.compile_file(&path).unwrap();
            let comp = loader.into_component_with_observer(compiled, Inject::empty(), None);
            let fiber = ctx
                .components()
                .use_component_with(
                    comp.clone(),
                    Arc::new(WasmPluginConfig::empty()),
                    FiberOptions::default(),
                )
                .unwrap();
            assert_eq!(fiber.settle().await, FiberSnapshot::Active);

            let canonical = if *name == "delta" {
                // Register `delta` with Blake3Hash::ZERO via `register`.
                hmr.register(&path, comp, WasmPluginManifest::new(*name), None)
                    .unwrap()
            } else {
                hmr.register_with_digest(&path, comp, WasmPluginManifest::new(*name), None, digest)
                    .unwrap()
            };

            paths.push(path);
            canonicals.push(canonical);
            fibers.push(fiber);
        }

        // Evict compile cache while keeping valid `.wasm.sig` for unchanged `alpha` and `gamma`
        // so trust reverification succeeds and Cranelift JIT compilation is still skipped.
        loader.clear_component_cache();
        assert_eq!(loader.cached_component_count(), 0);

        // Modify `beta` with a valid v2 signature.
        let beta_v2 = minimal_component_wasm(42);
        let beta_v2_env =
            WasmSignatureEnvelope::sign(kp.secret_key(), &beta_v2, Some("beta".to_owned()))
                .unwrap();
        std::fs::write(&paths[1], &beta_v2).unwrap();
        std::fs::write(
            WasmSignatureEnvelope::sidecar_path_for(&paths[1]),
            beta_v2_env.to_postcard().unwrap(),
        )
        .unwrap();

        let _guard = hmr.inner.reload_lock.lock().await;
        let events = hmr.reload_batch_locked(paths.clone(), true).await;
        drop(_guard);

        assert_eq!(events.len(), 4);
        assert_eq!(
            events[0],
            ReloadEvent::Skipped {
                path: canonicals[0].to_string_lossy().into_owned(),
                reason: "artifact digest unchanged".to_owned(),
            }
        );
        assert!(matches!(
            &events[1],
            ReloadEvent::Reloaded {
                path,
                plugin_name,
                replaced_fibers: 1,
            } if *path == canonicals[1].to_string_lossy() && plugin_name == "beta"
        ));
        assert_eq!(
            events[2],
            ReloadEvent::Skipped {
                path: canonicals[2].to_string_lossy().into_owned(),
                reason: "artifact digest unchanged".to_owned(),
            }
        );
        assert!(matches!(
            &events[3],
            ReloadEvent::Reloaded {
                path,
                plugin_name,
                replaced_fibers: 1,
            } if *path == canonicals[3].to_string_lossy() && plugin_name == "delta"
        ));

        // Only `beta` (changed) and `delta` (registered with Blake3Hash::ZERO) were compiled.
        assert_eq!(loader.cached_component_count(), 2);

        // Deleting `alpha.wasm.sig` or replacing `gamma.wasm.sig` with an untrusted/revoked key
        // MUST fail closed even with `skip_unchanged = true` and unchanged `.wasm` bytes.
        std::fs::remove_file(WasmSignatureEnvelope::sidecar_path_for(&paths[0])).unwrap();
        let revoked_kp = MlDsa65Keypair::generate().unwrap();
        let gamma_bytes = std::fs::read(&paths[2]).unwrap();
        let revoked_gamma_env = WasmSignatureEnvelope::sign(
            revoked_kp.secret_key(),
            &gamma_bytes,
            Some("gamma".to_owned()),
        )
        .unwrap();
        std::fs::write(
            WasmSignatureEnvelope::sidecar_path_for(&paths[2]),
            revoked_gamma_env.to_postcard().unwrap(),
        )
        .unwrap();

        let _guard = hmr.inner.reload_lock.lock().await;
        let fail_events = hmr
            .reload_batch_locked(vec![paths[0].clone(), paths[2].clone()], true)
            .await;
        drop(_guard);

        assert_eq!(fail_events.len(), 2);
        assert!(matches!(
            &fail_events[0],
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ));
        assert!(matches!(
            &fail_events[1],
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ));
        assert_eq!(loader.cached_component_count(), 2);

        // Forced reload (`skip_unchanged = false`) on `alpha` also fails closed.
        let forced_ev = hmr.reload_path(&paths[0]).await;
        assert!(matches!(
            forced_ev,
            ReloadEvent::Failed { error, .. } if error.phase == ReloadErrorPhase::Compile
        ));
        assert_eq!(loader.cached_component_count(), 2);

        hmr.dispose();
        for fiber in fibers {
            fiber.dispose().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepare_reload_handles_canonical_hit_symlink_alias_unregistered_and_reregister() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("cordis-hmr-lookup-first-{pid}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let kp = MlDsa65Keypair::generate().unwrap();
        let mut store = WasmTrustStore::new();
        store.insert(kp.public_key().clone());
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_store(store);
        let ctx = Context::new();
        let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());

        let write_signed = |path: &Path, bytes: &[u8], name: &str| {
            let env =
                WasmSignatureEnvelope::sign(kp.secret_key(), bytes, Some(name.to_owned())).unwrap();
            std::fs::write(path, bytes).unwrap();
            std::fs::write(
                WasmSignatureEnvelope::sidecar_path_for(path),
                env.to_postcard().unwrap(),
            )
            .unwrap();
        };

        let plugin_path = dir.join("lookup.wasm");
        let bytes_v1 = minimal_component_wasm(1);
        let digest_v1 = blake3_hash(&bytes_v1);
        write_signed(&plugin_path, &bytes_v1, "lookup");

        let compiled = loader.compile_file(&plugin_path).unwrap();
        let comp = loader.into_component_with_observer(compiled, Inject::empty(), None);
        let fiber = ctx
            .components()
            .use_component_with(
                comp.clone(),
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);

        let canonical = hmr
            .register_with_digest(
                &plugin_path,
                comp.clone(),
                WasmPluginManifest::new("lookup"),
                None,
                digest_v1,
            )
            .unwrap();

        // Re-registering an already-registered canonical key updates in place in O(1).
        let reregistered = hmr
            .register_with_digest(
                &canonical,
                comp,
                WasmPluginManifest::new("lookup-v2"),
                None,
                digest_v1,
            )
            .unwrap();
        assert_eq!(reregistered, canonical);
        assert_eq!(hmr.get_manifest(&canonical).unwrap().name, "lookup-v2");

        // 1. Canonical hit: direct lookup succeeds without canonicalization.
        let bytes_v2 = minimal_component_wasm(2);
        write_signed(&canonical, &bytes_v2, "lookup-v2");
        let ev = hmr.reload_path(&canonical).await;
        assert!(matches!(
            ev,
            ReloadEvent::Reloaded {
                ref path,
                ref plugin_name,
                replaced_fibers: 1,
            } if path == &canonical.to_string_lossy() && plugin_name == "lookup-v2"
        ));

        // 2. Unregistered path: falls back to canonicalize and returns Skipped.
        let unregistered = dir.join("missing.wasm");
        std::fs::write(&unregistered, &bytes_v1).unwrap();
        let skipped = hmr.reload_path(&unregistered).await;
        let canonical_unregistered = std::fs::canonicalize(&unregistered).unwrap();
        assert_eq!(
            skipped,
            ReloadEvent::Skipped {
                path: canonical_unregistered.to_string_lossy().into_owned(),
                reason: "plugin path is not registered".to_owned(),
            }
        );

        // 3. Symlink alias fallback (Unix): misses direct lookup, resolves via async canonicalize,
        //    and reloads the registered canonical plugin.
        #[cfg(unix)]
        {
            let alias_path = dir.join("alias.wasm");
            std::os::unix::fs::symlink(&canonical, &alias_path).unwrap();
            let bytes_v3 = minimal_component_wasm(3);
            write_signed(&canonical, &bytes_v3, "lookup-v2");
            let alias_ev = hmr.reload_path(&alias_path).await;
            assert!(matches!(
                alias_ev,
                ReloadEvent::Reloaded {
                    ref path,
                    ref plugin_name,
                    replaced_fibers: 1,
                } if path == &canonical.to_string_lossy() && plugin_name == "lookup-v2"
            ));
        }

        hmr.dispose();
        fiber.dispose().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
