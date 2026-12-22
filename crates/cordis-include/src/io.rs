use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_core::integrity::{Blake3Hash, blake3_hash};
use cordis_core::lock::lock;
use cordis_fs::{AccessMode, FsErrorCode, PathInput, VersionedText, WriteOptions};
use cordis_spec::{ConfigValue, PathSegment, SpecHostBoundary as _, dump_json_array};
use futures_util::future::{join, join_all};

use crate::engine::LoadReconcileError;
use crate::error::IncludeError;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::host::{ValidatedWasmBatch, prevalidate_wasm_actions_async_with_profile};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::interpolate::interpolate_env_items;
use crate::interpolate::interpolate_env_map;
use crate::journal::{
    ChangeValue, Journal, apply_journal, apply_journal_with_ledger, merge_journal,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::journal::{flatten_ref, reconcile_ref};
use crate::overlay::{overlay_layers_to_patches, parse_overlay_yaml};
use crate::patch::{PatchOptions, apply_patches};
use crate::state::{ConfigFormat, Include, IncludeInner, IncludeState, compute_composite_digest};
use crate::tree::IncrementalOutcome;
use crate::yaml::{dump_yaml_array, parse_yaml_with_offsets};

pub(crate) fn interpolate_changes(
    changes: &[(String, ChangeValue)],
    env: &HashMap<String, String>,
) -> Result<Vec<(String, ChangeValue)>, LoadReconcileError> {
    let mut out = Vec::with_capacity(changes.len());
    let mut issues = Vec::new();
    for (key, value) in changes {
        match value {
            ChangeValue::Delete => out.push((key.clone(), ChangeValue::Delete)),
            ChangeValue::Set(val) => {
                let base_path = [PathSegment::Key(key.clone())];
                let res = interpolate_env_map(val, env, &base_path);
                issues.extend(res.issues);
                out.push((key.clone(), ChangeValue::Set(res.value)));
            }
        }
    }
    if !issues.is_empty() {
        return Err(LoadReconcileError::EnvInterpolation(issues));
    }
    Ok(out)
}

struct PatchSnapshot {
    overlay_patches: Vec<PatchOptions>,
    programmatic_patches: Vec<PatchOptions>,
    engine_patches: Vec<PatchOptions>,
}

struct PendingJournalGuard<'a> {
    state: &'a IncludeState,
    batch: Option<Journal>,
    patch_snapshot: Option<PatchSnapshot>,
}

impl<'a> PendingJournalGuard<'a> {
    fn new(state: &'a IncludeState, batch: Journal) -> Self {
        Self {
            state,
            batch: Some(batch),
            patch_snapshot: None,
        }
    }

    fn record_patch_snapshot(&mut self, inner: &IncludeInner) {
        self.patch_snapshot = Some(PatchSnapshot {
            overlay_patches: inner.overlay_patches.clone(),
            programmatic_patches: inner.programmatic_patches.clone(),
            engine_patches: inner.engine.patches().to_vec(),
        });
    }

    fn commit(&mut self) {
        self.batch = None;
        self.patch_snapshot = None;
    }
}

impl Drop for PendingJournalGuard<'_> {
    fn drop(&mut self) {
        let Some(mut batch) = self.batch.take() else {
            return;
        };
        let mut inner = lock(&self.state.inner);
        if let Some(snapshot) = self.patch_snapshot.take() {
            inner.overlay_patches = snapshot.overlay_patches;
            inner.programmatic_patches = snapshot.programmatic_patches;
            inner.engine.set_patches(snapshot.engine_patches);
        }
        let later = std::mem::take(inner.engine.journal_mut());
        for (id, record) in later.into_entries() {
            merge_journal(&mut batch, &id, record);
        }
        *inner.engine.journal_mut() = batch;
    }
}

impl Include {
    pub(crate) async fn read_initial(
        &self,
        initial: Option<Vec<ConfigValue>>,
    ) -> Result<(), IncludeError> {
        match self.read_and_reconcile().await {
            Ok(()) => Ok(()),
            Err(IncludeError::Fs(err)) if err.code == FsErrorCode::NotFound => {
                let Some(initial_decls) = initial else {
                    return Err(IncludeError::NotFound(self.state.url.as_str().to_owned()));
                };
                let text = self.dump_declarations(&initial_decls)?;
                self.write_atomic(&text, None, None, None).await?;
                self.read_and_reconcile().await
            }
            Err(err) => Err(err),
        }
    }

    #[doc(hidden)]
    pub async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
        let base_file = self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?;
        let base_future = base_file.text_with_version(None);
        let overlay_futures =
            self.state
                .overlay_urls
                .iter()
                .enumerate()
                .map(|(idx, maybe_url)| async move {
                    let Some(overlay_url) = maybe_url else {
                        return Ok((idx, None));
                    };
                    match self
                        .state
                        .fs
                        .file(PathInput::from(overlay_url.clone()))?
                        .text(None)
                        .await
                    {
                        Ok(text) => {
                            let digest = blake3_hash(text.as_bytes());
                            Ok((idx, Some((overlay_url.as_str().to_owned(), text, digest))))
                        }
                        Err(err) if err.code == FsErrorCode::NotFound => Ok((idx, None)),
                        Err(err) => Err(IncludeError::Fs(err)),
                    }
                });
        let (base_res, overlay_results) = join(base_future, join_all(overlay_futures)).await;
        let VersionedText {
            text: content,
            version,
        } = base_res?;

        let base_digest = blake3_hash(content.as_bytes());
        let mut overlay_texts: [Option<(String, String)>; 3] = [None, None, None];
        let mut overlay_digests: [Option<Blake3Hash>; 3] = [None, None, None];
        for res in overlay_results {
            let (idx, entry) = res?;
            if let Some((name, text, digest)) = entry {
                overlay_digests[idx] = Some(digest);
                overlay_texts[idx] = Some((name, text));
            }
        }

        let composite_digest = compute_composite_digest(base_digest, &overlay_digests);

        // Early digest short-circuit under lock before doing any YAML parsing.
        {
            let mut inner = lock(&self.state.inner);
            inner.engine.journal().verify_head()?;
            if !inner.env_dirty
                && inner.cached_digest == Some(composite_digest)
                && inner.cached_base_digest == Some(base_digest)
                && inner.cached_content.as_deref() == Some(content.as_str())
            {
                inner.cached_version = version;
                return Ok(());
            }
        }

        // Parse base YAML once and compute overlay patches off-lock so concurrent
        // `effective_tree()` readers are never blocked by YAML parsing.
        let (base_doc, base_offsets) = parse_yaml_with_offsets(&content);
        let base_valid =
            base_doc.errors.is_empty() && matches!(base_doc.value, ConfigValue::Array(_));
        let next_overlay_patches = if overlay_texts.iter().all(Option::is_none) {
            Vec::new()
        } else if base_valid && let ConfigValue::Array(base_items) = &base_doc.value {
            let mut parsed_layers: Vec<Vec<ConfigValue>> = Vec::with_capacity(3);
            for (overlay_name, overlay_text) in overlay_texts.iter().flatten() {
                let layer_items = parse_overlay_yaml(overlay_name, overlay_text)
                    .map_err(LoadReconcileError::Yaml)?;
                parsed_layers.push(layer_items);
            }
            let layer_slices: Vec<&[ConfigValue]> =
                parsed_layers.iter().map(Vec::as_slice).collect();
            overlay_layers_to_patches(base_items, &layer_slices)
        } else {
            Vec::new()
        };

        // Off-lock async pre-validation of all enabled declarative `.wasm` entries so
        // `Mutex<IncludeInner>` is never held across filesystem canonicalization or manifest
        // parsing, and each plugin is validated once instead of 3x.
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let prevalidated_wasm: Option<ValidatedWasmBatch> = if base_valid
            && let ConfigValue::Array(base_items) = &base_doc.value
        {
            let snapshot = {
                let mut inner = lock(&self.state.inner);
                inner.engine.journal().verify_head()?;
                if !inner.env_dirty
                    && inner.cached_digest == Some(composite_digest)
                    && inner.cached_base_digest == Some(base_digest)
                    && inner.cached_content.as_deref() == Some(content.as_str())
                {
                    inner.cached_version = version;
                    return Ok(());
                }
                let has_journal = !inner.engine.journal().is_empty();
                let prev_base_data = (inner.cached_content.is_some() && has_journal)
                    .then(|| inner.engine.base_data().to_vec());
                (
                    inner.engine.effective_tree().to_vec(),
                    inner.programmatic_patches.clone(),
                    has_journal.then(|| inner.engine.journal().clone()),
                    prev_base_data,
                    inner.host.base_dir().map(std::path::Path::to_path_buf),
                    inner.host.wasm_loader().cloned(),
                    inner.host.wasm_profile(),
                    inner.host.components().clone(),
                    inner.engine.env_snapshot(),
                )
            };
            let (
                prev_effective_tree,
                programmatic_patches,
                maybe_journal,
                prev_base_data,
                base_dir,
                wasm_loader,
                wasm_profile,
                components,
                env_snapshot,
            ) = snapshot;

            let owned_candidate_tree: Option<Vec<ConfigValue>> = if next_overlay_patches.is_empty()
                && programmatic_patches.is_empty()
                && maybe_journal.is_none()
            {
                None
            } else {
                let mut combined_patches =
                    Vec::with_capacity(next_overlay_patches.len() + programmatic_patches.len());
                combined_patches.extend(next_overlay_patches.iter().cloned());
                combined_patches.extend(programmatic_patches);
                let patch_res = apply_patches(base_items, &combined_patches);
                let mut candidate_tree = patch_res.data;
                if let Some(mut next_journal) = maybe_journal {
                    if let Some(prev_base) = prev_base_data {
                        let base_flat = flatten_ref(&prev_base);
                        let next_flat = flatten_ref(base_items);
                        let _ =
                            reconcile_ref(&mut next_journal, &base_flat, &next_flat, |id, key| {
                                patch_res.index.file_owned(id, key)
                            });
                    }
                    let _ = apply_journal(&mut candidate_tree, &next_journal, |_, _| true);
                }
                Some(candidate_tree)
            };
            let candidate_slice = owned_candidate_tree
                .as_deref()
                .unwrap_or(base_items.as_slice());
            let (interpolated_candidate, issues) =
                interpolate_env_items(candidate_slice, env_snapshot.as_ref(), &[]);
            if !issues.is_empty() {
                return Err(IncludeError::from(LoadReconcileError::EnvInterpolation(
                    issues,
                )));
            }
            let candidate_actions =
                cordis_spec::diff_group(&prev_effective_tree, &interpolated_candidate);
            let batch = prevalidate_wasm_actions_async_with_profile(
                &candidate_actions,
                base_dir.as_deref(),
                wasm_loader.as_ref(),
                wasm_profile,
                &components,
            )
            .await
            .map_err(|err| IncludeError::from(LoadReconcileError::Host(err)))?;
            Some(batch)
        } else {
            None
        };

        let should_write_after = {
            let mut inner = lock(&self.state.inner);
            inner.engine.journal().verify_head()?;
            if !inner.env_dirty
                && inner.cached_digest == Some(composite_digest)
                && inner.cached_base_digest == Some(base_digest)
                && inner.cached_content.as_deref() == Some(content.as_str())
            {
                inner.cached_version = version;
                return Ok(());
            }

            let prev_engine_patches = if base_valid {
                let prev = inner.engine.patches().to_vec();
                let mut combined_patches = Vec::with_capacity(
                    next_overlay_patches.len() + inner.programmatic_patches.len(),
                );
                combined_patches.extend(next_overlay_patches.iter().cloned());
                combined_patches.extend(inner.programmatic_patches.iter().cloned());
                inner.engine.set_patches(combined_patches);
                Some(prev)
            } else {
                None
            };

            let IncludeInner {
                engine,
                host,
                active_tree,
                cached_content,
                cached_base_digest,
                cached_overlay_digests,
                cached_digest,
                cached_version,
                env_dirty,
                ledger,
                overlay_patches,
                conflicts,
                warnings,
                ..
            } = &mut *inner;
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            if let Some(batch) = prevalidated_wasm {
                host.set_prevalidated_wasm_batch(batch);
            }
            let res = engine.load_parsed_and_reconcile(&content, base_doc, base_offsets, host);
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            host.clear_prevalidated_wasm_batch();
            let res = match res {
                Ok(res) => res,
                Err(err) => {
                    if let Some(prev) = prev_engine_patches {
                        engine.set_patches(prev);
                    }
                    return Err(err.into());
                }
            };
            active_tree.rebuild(res.effective_tree);
            *cached_content = Some(content);
            *cached_base_digest = Some(base_digest);
            *cached_overlay_digests = overlay_digests;
            *cached_digest = Some(composite_digest);
            *cached_version = version;
            *env_dirty = false;
            *overlay_patches = next_overlay_patches;

            let mut layer_digests: Vec<(&str, Option<Blake3Hash>)> = Vec::with_capacity(4);
            layer_digests.push((self.state.url.as_str(), Some(base_digest)));
            for (idx, maybe_url) in self.state.overlay_urls.iter().enumerate() {
                if let Some(overlay_url) = maybe_url {
                    layer_digests.push((overlay_url.as_str(), overlay_digests[idx]));
                }
            }
            let _ = ledger.append_postcard(
                "include.reconcile",
                &(self.state.url.as_str(), composite_digest, layer_digests),
            );
            conflicts.extend(res.conflicts);
            warnings.extend(res.warnings);
            warnings.extend(host.take_warnings());
            !engine.journal().is_empty()
        };

        if should_write_after {
            self.state.dirty_write.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    pub(crate) fn finish_incremental_locked(
        inner: &mut IncludeInner,
        outcome: IncrementalOutcome,
    ) -> Result<(), IncludeError> {
        match outcome {
            IncrementalOutcome::Applied { actions, warnings } => {
                inner.warnings.extend(warnings);
                if !actions.is_empty()
                    && let Err(err) = inner.host.apply_group_actions(&actions)
                {
                    // Resync active_tree from live group state so state never drifts.
                    let live_tree = inner.host.group().config();
                    inner.active_tree.rebuild(Arc::new(live_tree));
                    return Err(err.into());
                }
                Ok(())
            }
            IncrementalOutcome::Fallback => Self::rebuild_in_memory_locked(inner),
        }
    }

    pub(crate) fn rebuild_in_memory_locked(inner: &mut IncludeInner) -> Result<(), IncludeError> {
        let patch_res = apply_patches(inner.engine.base_data(), inner.engine.patches());
        inner.warnings.extend(patch_res.warnings);
        let mut next_tree = patch_res.data;
        let journal_warnings =
            apply_journal_with_ledger(&mut next_tree, inner.engine.journal_mut(), |_, _| true)?;
        inner.warnings.extend(journal_warnings);
        let next_tree = inner.engine.interpolate_tree(&next_tree)?;
        let prev_tree = inner.host.group().config();
        let actions = cordis_spec::diff_group(&prev_tree, &next_tree);
        if !actions.is_empty()
            && let Err(err) = inner.host.apply_group_actions(&actions)
        {
            let live_tree = inner.host.group().config();
            inner.active_tree.rebuild(Arc::new(live_tree));
            return Err(err.into());
        }
        inner.active_tree.rebuild(Arc::new(next_tree));
        Ok(())
    }

    pub(crate) async fn write_pending_journal(&self) -> Result<(), IncludeError> {
        let (expected, expected_base_digest, expected_version) = {
            let inner = lock(&self.state.inner);
            if inner.engine.journal().is_empty() {
                return Ok(());
            }
            inner.engine.journal().verify_head()?;
            (
                inner.cached_content.clone(),
                inner.cached_base_digest,
                inner.cached_version.clone(),
            )
        };
        let Some(expected) = expected else {
            return Ok(());
        };

        // Snapshot and drain the current journal batch.
        let (batch, routed_data, routed_patches, patched, unchanged) = {
            let mut inner = lock(&self.state.inner);
            let route = inner.engine.route_pending_journal();
            let unchanged = route.data.as_slice() == inner.engine.base_data();
            inner.warnings.extend(route.warnings);
            let batch: Journal = std::mem::take(inner.engine.journal_mut());
            (batch, route.data, route.patches, route.patched, unchanged)
        };
        let mut journal_guard = PendingJournalGuard::new(&self.state, batch);

        if unchanged {
            if patched {
                let mut inner = lock(&self.state.inner);
                let mut candidate_tree = apply_patches(&routed_data, &routed_patches).data;
                if !inner.engine.journal().is_empty() {
                    let _ = apply_journal(&mut candidate_tree, inner.engine.journal(), |_, _| true);
                }
                inner.engine.interpolate_tree(&candidate_tree)?;
                journal_guard.record_patch_snapshot(&inner);
                let split_at = inner.overlay_patches.len().min(routed_patches.len());
                inner.overlay_patches = routed_patches[..split_at].to_vec();
                inner.programmatic_patches = routed_patches[split_at..].to_vec();
                inner.engine.set_patches(routed_patches);
                if inner.cached_content.is_some() {
                    let IncludeInner {
                        engine,
                        host,
                        active_tree,
                        conflicts,
                        warnings,
                        ..
                    } = &mut *inner;
                    let res = engine.reapply_patches_and_reconcile(host)?;
                    active_tree.rebuild(res.effective_tree);
                    conflicts.extend(res.conflicts);
                    warnings.extend(res.warnings);
                }
            }
            journal_guard.commit();
            return Ok(());
        }

        // Validate interpolation of the merged post-route tree before writing to disk
        // so an unresolvable placeholder never corrupts the file or drops the journal batch.
        {
            let mut inner = lock(&self.state.inner);
            let effective_patches = if patched {
                routed_patches.as_slice()
            } else {
                inner.engine.patches()
            };
            let mut candidate_tree = apply_patches(&routed_data, effective_patches).data;
            if !inner.engine.journal().is_empty() {
                let _ = apply_journal(&mut candidate_tree, inner.engine.journal(), |_, _| true);
            }
            inner.engine.interpolate_tree(&candidate_tree)?;
        }

        let text = self.dump_declarations(&routed_data)?;

        // Check write permission before atomic save (POSIX rename can overwrite read-only files).
        if let Err(err) = self
            .state
            .fs
            .access(PathInput::from(self.state.url.clone()), AccessMode::Write)
            .await
        {
            if err.code == FsErrorCode::NotFound {
                return Ok(());
            }
            return Err(IncludeError::Fs(err));
        }

        match self
            .write_atomic(
                &text,
                Some(&expected),
                expected_base_digest,
                expected_version.as_deref(),
            )
            .await
        {
            Ok(written_version) => {
                journal_guard.commit();
                let written_base_digest = blake3_hash(text.as_bytes());
                let mut inner = lock(&self.state.inner);
                let written_composite_digest =
                    compute_composite_digest(written_base_digest, &inner.cached_overlay_digests);
                let IncludeInner {
                    engine,
                    host,
                    active_tree,
                    cached_content,
                    cached_base_digest,
                    cached_digest,
                    cached_version,
                    ledger,
                    overlay_patches,
                    programmatic_patches,
                    warnings,
                    ..
                } = &mut *inner;
                let res = match engine.commit_direct(
                    routed_data,
                    patched.then_some(routed_patches),
                    text.clone(),
                    host,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        let live_tree = host.group().config();
                        active_tree.rebuild(Arc::new(live_tree));
                        drop(inner);
                        self.state.dirty_read.store(true, Ordering::SeqCst);
                        return Err(err.into());
                    }
                };
                if patched {
                    let next_patches = engine.patches();
                    let split_at = overlay_patches.len().min(next_patches.len());
                    *overlay_patches = next_patches[..split_at].to_vec();
                    *programmatic_patches = next_patches[split_at..].to_vec();
                }
                active_tree.rebuild(res.effective_tree);
                *cached_content = Some(text);
                *cached_base_digest = Some(written_base_digest);
                *cached_digest = Some(written_composite_digest);
                *cached_version = written_version;
                let _ = ledger.append_postcard(
                    "include.write",
                    &(
                        self.state.url.as_str(),
                        written_base_digest,
                        written_composite_digest,
                    ),
                );
                warnings.extend(res.warnings);
                warnings.extend(host.take_warnings());
                Ok(())
            }
            Err(IncludeError::Fs(err)) if err.code == FsErrorCode::NotFound => Ok(()),
            Err(IncludeError::StaleWrite) => {
                self.state.stale_retries.fetch_add(1, Ordering::SeqCst);
                self.state.dirty_read.store(true, Ordering::SeqCst);
                self.state.dirty_write.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn write_atomic(
        &self,
        text: &str,
        expected_content: Option<&str>,
        expected_digest: Option<Blake3Hash>,
        expected_version: Option<&str>,
    ) -> Result<Option<String>, IncludeError> {
        let file = self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?;

        if let Some(version) = expected_version {
            match file
                .write(
                    text,
                    WriteOptions {
                        atomic: true,
                        if_match: Some(version.to_owned()),
                        ..WriteOptions::default()
                    },
                )
                .await
            {
                Ok(res) => return Ok(res.version),
                Err(err) if err.code == FsErrorCode::VersionMismatch => {
                    return Err(IncludeError::StaleWrite);
                }
                Err(err) if err.code == FsErrorCode::NotSupported => {
                    // Provider does not support conditional `if_match` writes; fall back to
                    // digest/content-based stale check + unconditional atomic write below.
                }
                Err(err) => return Err(IncludeError::Fs(err)),
            }
        }

        if expected_digest.is_some() || expected_content.is_some() {
            let current = file.text(None).await?;
            let disk_changed = match (expected_digest, expected_content) {
                (Some(digest), _) => blake3_hash(current.as_bytes()) != digest,
                (None, Some(expected)) => current != expected,
                (None, None) => false,
            };
            if disk_changed {
                return Err(IncludeError::StaleWrite);
            }
        }

        let res = file
            .write(
                text,
                WriteOptions {
                    atomic: true,
                    ..WriteOptions::default()
                },
            )
            .await
            .map_err(|err| {
                if err.code == FsErrorCode::VersionMismatch {
                    IncludeError::StaleWrite
                } else {
                    IncludeError::Fs(err)
                }
            })?;
        Ok(res.version)
    }

    fn dump_declarations(&self, data: &[ConfigValue]) -> Result<String, IncludeError> {
        match self.state.format {
            ConfigFormat::Yaml => Ok(dump_yaml_array(data)),
            ConfigFormat::Json => {
                let mut s = dump_json_array(data);
                s.push('\n');
                Ok(s)
            }
        }
    }
}
